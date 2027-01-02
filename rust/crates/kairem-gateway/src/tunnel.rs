//! mTLS + WebSocket reverse-tunnel hub for local `kairem-node` workers (ADR-007, I-01, I-02, I-03, I-05, I-08).

use std::borrow::Cow;
use std::cmp::Reverse;
use std::collections::HashMap;
use std::fmt;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use futures_util::{SinkExt, StreamExt};
use http::header::{AUTHORIZATION, CONTENT_TYPE};
use http::{Response, StatusCode};
use kairem_ir::Dialect;
use kairem_ir::tunnel::{
    LocalModelSpec, MAX_ERROR_MESSAGE_LEN, MAX_TUNNEL_FRAME_BYTES, TunnelFrame, TunnelFrameError,
    verify_payload_model,
};
use kairem_router::{PrefixAffinityKey, affinity_score, prefix_fingerprint};
use kairem_security::Uuid;
use kairem_security::auth::Authenticator;
use kairem_security::node_auth::{
    ClientCertFingerprint, NodeAuthenticator, NodeScope, VerifiedNodeIdentity,
};
use rustls::server::WebPkiClientVerifier;
use rustls::{RootCertStore, ServerConfig};
use rustls_pki_types::{CertificateDer, PrivateKeyDer};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::{Notify, mpsc, oneshot, watch};
use tokio_rustls::TlsAcceptor;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::handshake::server::{
    ErrorResponse as WsErrorResponse, Request as WsRequest, Response as WsResponse,
};
use tokio_tungstenite::tungstenite::protocol::WebSocketConfig;

use crate::abort::{AbortHandle, AbortSignal, abort_channel};
use crate::pipeline::{GatewayRoute, ProtocolError, StreamTranslator, translate_request};

const DEFAULT_HEARTBEAT_INTERVAL_MS: u64 = 15_000;
const DEFAULT_STREAM_IDLE_TIMEOUT_MS: u64 = 60_000;
const DEFAULT_STREAM_TOTAL_TIMEOUT_MS: u64 = 240_000;
const OUTBOUND_DATA_QUEUE_CAPACITY: usize = 64;
const PRIORITY_CONTROL_QUEUE_CAPACITY: usize = 256;
const INBOUND_STREAM_QUEUE_CAPACITY: usize = 256;
const CLIENT_STREAM_QUEUE_CAPACITY: usize = 64;
const REVOKE_CLOSE_WAIT_MS: u64 = 100;
const AFFINITY_PROVIDER_ID: &str = "local-node";
const AFFINITY_NODE_WEIGHT: u32 = u32::MAX;

/// Redacted errors produced by the mTLS local-node tunnel hub (`I-01`, `I-02`).
#[derive(Clone, PartialEq, Eq)]
pub enum TunnelHubError {
    InvalidTlsConfig,
    Unauthorized,
    ModelNotFound,
    ModelMismatch,
    UnsupportedDialect,
    NodeDisconnected,
    StreamTimeout,
    StreamFailed { status: u16, message: String },
    Protocol(ProtocolError),
    PayloadTooLarge,
    BackpressureFull,
    Io,
}

impl fmt::Debug for TunnelHubError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidTlsConfig => f.write_str("InvalidTlsConfig"),
            Self::Unauthorized => f.write_str("Unauthorized"),
            Self::ModelNotFound => f.write_str("ModelNotFound"),
            Self::ModelMismatch => f.write_str("ModelMismatch"),
            Self::UnsupportedDialect => f.write_str("UnsupportedDialect"),
            Self::NodeDisconnected => f.write_str("NodeDisconnected"),
            Self::StreamTimeout => f.write_str("StreamTimeout"),
            Self::StreamFailed { status, .. } => f
                .debug_struct("StreamFailed")
                .field("status", status)
                .field("message", &"[redacted]")
                .finish(),
            Self::Protocol(err) => f.debug_tuple("Protocol").field(err).finish(),
            Self::PayloadTooLarge => f.write_str("PayloadTooLarge"),
            Self::BackpressureFull => f.write_str("BackpressureFull"),
            Self::Io => f.write_str("Io"),
        }
    }
}

impl fmt::Display for TunnelHubError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidTlsConfig => f.write_str("invalid mTLS server configuration"),
            Self::Unauthorized => f.write_str("unauthorized"),
            Self::ModelNotFound => f.write_str("requested model is not available for tenant"),
            Self::ModelMismatch => f.write_str("payload model does not match target model"),
            Self::UnsupportedDialect => f.write_str("unsupported local node backend dialect"),
            Self::NodeDisconnected => f.write_str("local node tunnel session disconnected"),
            Self::StreamTimeout => f.write_str("local node inference stream timed out"),
            Self::StreamFailed { status, .. } => {
                write!(f, "local node stream failed with status {status}")
            }
            Self::Protocol(err) => err.fmt(f),
            Self::PayloadTooLarge => f.write_str("tunnel frame payload exceeds maximum wire size"),
            Self::BackpressureFull => f.write_str("local node tunnel backpressure queue is full"),
            Self::Io => f.write_str("tunnel transport I/O error"),
        }
    }
}

impl std::error::Error for TunnelHubError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Protocol(err) => Some(err),
            _ => None,
        }
    }
}

/// Builds a fail-closed `rustls::ServerConfig` enforcing mandatory client certificate mTLS.
///
/// Uses `ring` as the cryptographic provider and rejects empty server certificate chains,
/// empty client CA root stores, or any malformed CA certificate.
pub fn build_mtls_server_config(
    server_cert_chain: Vec<CertificateDer<'static>>,
    server_key: PrivateKeyDer<'static>,
    client_ca_roots: Vec<CertificateDer<'static>>,
) -> Result<Arc<ServerConfig>, TunnelHubError> {
    if server_cert_chain.is_empty() || client_ca_roots.is_empty() {
        return Err(TunnelHubError::InvalidTlsConfig);
    }

    // rustls 0.23.49 marks ring::default_provider deprecated due to lack of post-quantum algorithms;
    // the workspace standardizes on ring 0.17 to avoid pulling aws-lc-rs C/assembly dependencies.
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut roots = RootCertStore::empty();
    for cert in client_ca_roots {
        roots
            .add(cert)
            .map_err(|_| TunnelHubError::InvalidTlsConfig)?;
    }

    let verifier =
        WebPkiClientVerifier::builder_with_provider(Arc::new(roots), Arc::clone(&provider))
            .build()
            .map_err(|_| TunnelHubError::InvalidTlsConfig)?;

    let config = ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|_| TunnelHubError::InvalidTlsConfig)?
        .with_client_cert_verifier(verifier)
        .with_single_cert(server_cert_chain, server_key)
        .map_err(|_| TunnelHubError::InvalidTlsConfig)?;

    Ok(Arc::new(config))
}

enum PriorityFrame {
    Encoded(Vec<u8>),
    Pong(Vec<u8>),
}

#[derive(Clone, Debug)]
enum ShutdownSignal {
    Running,
    CloseOnly,
    Revoke(Vec<u8>),
}

impl ShutdownSignal {
    fn is_stopped(&self) -> bool {
        !matches!(self, Self::Running)
    }
}

enum NodeTerminalEvent {
    End,
    Error { status: u16, message: String },
    BackpressureFull,
    Disconnected,
}

struct ActiveStreamEntry {
    chunk_tx: mpsc::Sender<Vec<u8>>,
    terminal_tx: oneshot::Sender<NodeTerminalEvent>,
}

enum ChunkRoute {
    Delivered,
    Full(ActiveStreamEntry),
    Closed,
    Missing,
}

struct NodeSession {
    generation: u64,
    session_id: String,
    node_id: Uuid,
    tenant_id: Uuid,
    scope: NodeScope,
    expires_at_ms: u64,
    models: RwLock<Vec<LocalModelSpec>>,
    active_streams: Mutex<HashMap<String, ActiveStreamEntry>>,
    priority_tx: mpsc::Sender<PriorityFrame>,
    data_tx: mpsc::Sender<Vec<u8>>,
    shutdown_tx: watch::Sender<ShutdownSignal>,
    closed: AtomicBool,
    pump_exited: AtomicBool,
    closed_notify: Notify,
}

impl NodeSession {
    const fn is_expired(&self, now_ms: u64) -> bool {
        now_ms >= self.expires_at_ms
    }

    fn models_snapshot(&self) -> Vec<LocalModelSpec> {
        match self.models.read() {
            Ok(guard) => guard.clone(),
            Err(_) => Vec::new(),
        }
    }

    fn find_model(&self, model_id: &str) -> Option<LocalModelSpec> {
        let guard = self.models.read().ok()?;
        guard.iter().find(|m| m.model_id == model_id).cloned()
    }

    fn set_models(&self, models: Vec<LocalModelSpec>) {
        if let Ok(mut guard) = self.models.write() {
            *guard = models;
        }
    }

    fn insert_active_stream(
        &self,
        request_id: String,
        entry: ActiveStreamEntry,
    ) -> Result<(), TunnelHubError> {
        if self.closed.load(Ordering::Acquire) {
            return Err(TunnelHubError::NodeDisconnected);
        }
        let mut guard = self
            .active_streams
            .lock()
            .map_err(|_| TunnelHubError::NodeDisconnected)?;
        if self.closed.load(Ordering::Acquire) {
            return Err(TunnelHubError::NodeDisconnected);
        }
        guard.insert(request_id, entry);
        Ok(())
    }

    fn route_chunk(&self, request_id: &str, chunk: Vec<u8>) -> ChunkRoute {
        let Ok(mut guard) = self.active_streams.lock() else {
            return ChunkRoute::Missing;
        };
        let Some(entry) = guard.get(request_id) else {
            return ChunkRoute::Missing;
        };
        match entry.chunk_tx.try_send(chunk) {
            Ok(()) => ChunkRoute::Delivered,
            Err(mpsc::error::TrySendError::Full(_)) => match guard.remove(request_id) {
                Some(removed) => ChunkRoute::Full(removed),
                None => ChunkRoute::Missing,
            },
            Err(mpsc::error::TrySendError::Closed(_)) => {
                guard.remove(request_id);
                ChunkRoute::Closed
            }
        }
    }

    fn remove_active_stream(&self, request_id: &str) -> Option<ActiveStreamEntry> {
        let mut guard = self.active_streams.lock().ok()?;
        guard.remove(request_id)
    }

    fn fail_all_streams(&self) {
        self.closed.store(true, Ordering::Release);
        let drained: Vec<ActiveStreamEntry> = match self.active_streams.lock() {
            Ok(mut guard) => guard.drain().map(|(_, entry)| entry).collect(),
            Err(poisoned) => poisoned
                .into_inner()
                .drain()
                .map(|(_, entry)| entry)
                .collect(),
        };
        for entry in drained {
            let _ = entry.terminal_tx.send(NodeTerminalEvent::Disconnected);
            drop(entry.chunk_tx);
        }
    }

    /// Attempts to enqueue a bounded priority frame; returns `false` if the control queue is full.
    fn try_send_priority(&self, msg: PriorityFrame) -> bool {
        match self.priority_tx.try_send(msg) {
            Ok(()) => true,
            Err(mpsc::error::TrySendError::Full(_)) => false,
            Err(mpsc::error::TrySendError::Closed(_)) => false,
        }
    }

    /// Enqueues an encoded control frame onto the bounded priority channel.
    /// Returns `false` if the control queue overflowed (caller should close flooding peer).
    fn send_priority_frame(&self, frame: &TunnelFrame) -> bool {
        let Ok(encoded) = frame.encode_bytes() else {
            return false;
        };
        self.try_send_priority(PriorityFrame::Encoded(encoded))
    }

    fn signal_close_if_running(&self) {
        let _ = self.shutdown_tx.send_if_modified(|state| {
            if matches!(state, ShutdownSignal::Running) {
                *state = ShutdownSignal::CloseOnly;
                true
            } else {
                false
            }
        });
    }

    fn trigger_close_only(&self) {
        self.fail_all_streams();
        self.signal_close_if_running();
    }

    fn trigger_revoke(&self, reason: &str) {
        self.fail_all_streams();
        let sanitized = sanitize_revoke_reason(reason);
        let frame = TunnelFrame::Revoke { reason: sanitized };
        if let Ok(encoded) = frame.encode_bytes() {
            // Delivered via watch channel so Revoke is guaranteed even if priority_tx is saturated.
            let _ = self.shutdown_tx.send(ShutdownSignal::Revoke(encoded));
        } else {
            self.signal_close_if_running();
        }
    }
}

struct StreamCancelGuard {
    session: Arc<NodeSession>,
    request_id: String,
    finished: AtomicBool,
}

impl StreamCancelGuard {
    fn cancel_if_active(&self) {
        if !self.finished.swap(true, Ordering::AcqRel) {
            self.session.remove_active_stream(&self.request_id);
            let frame = TunnelFrame::StreamCancel {
                request_id: self.request_id.clone(),
            };
            if !self.session.send_priority_frame(&frame) {
                self.session.trigger_close_only();
            }
        }
    }

    fn mark_finished(&self) {
        self.finished.store(true, Ordering::Release);
        self.session.remove_active_stream(&self.request_id);
    }
}

/// Client-facing stream handle backed by a remote `kairem-node` over the mTLS WSS tunnel.
///
/// Calling [`Self::abort`] or dropping the handle immediately enqueues a high-priority
/// [`TunnelFrame::StreamCancel`] frame so remote generation halts well within `< 50ms` (`I-08`).
pub struct NodeStreamHandle {
    node_id: Uuid,
    request_id: String,
    rx: mpsc::Receiver<Result<Vec<u8>, TunnelHubError>>,
    local_abort: AbortHandle,
    cancel_guard: Arc<StreamCancelGuard>,
}

impl NodeStreamHandle {
    /// Returns the authenticated remote node ID serving this stream.
    #[must_use]
    pub fn node_id(&self) -> Uuid {
        self.node_id
    }

    /// Returns the unique request identifier assigned on the tunnel wire.
    #[must_use]
    pub fn request_id(&self) -> &str {
        &self.request_id
    }

    /// Receives the next wire chunk (translated to ingress dialect or lossless fast-path).
    pub async fn next_chunk(&mut self) -> Option<Result<Vec<u8>, TunnelHubError>> {
        if self.local_abort.is_aborted() {
            return None;
        }
        self.rx.recv().await
    }

    /// Immediately cancels the in-flight stream and sends a prioritized `StreamCancel` frame.
    pub fn abort(&self) {
        self.local_abort.abort();
        self.cancel_guard.cancel_if_active();
    }
}

impl Drop for NodeStreamHandle {
    fn drop(&mut self) {
        self.abort();
    }
}

impl fmt::Debug for NodeStreamHandle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NodeStreamHandle")
            .field("node_id", &self.node_id)
            .field("request_id", &self.request_id)
            .field("aborted", &self.local_abort.is_aborted())
            .finish()
    }
}

/// Configuration parameters for [`NodeTunnelHub`] session lifecycle and streaming timeouts.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NodeTunnelHubConfig {
    /// Advertised heartbeat interval in milliseconds (clamped to `>= 1`).
    pub heartbeat_interval_ms: u64,
    /// Inbound idle liveness timeout in milliseconds.
    ///
    /// When `None`, defaults to `heartbeat_interval_ms.saturating_mul(3).max(1)`.
    pub idle_timeout_ms: Option<u64>,
    /// Per-stream chunk idle timeout in milliseconds (clamped to `>= 1`).
    pub stream_idle_timeout_ms: u64,
    /// Total wall-clock timeout per stream in milliseconds (clamped to `>= 1`).
    pub stream_total_timeout_ms: u64,
    /// Optional upper bound on the active-session expiry-check sleep in milliseconds.
    ///
    /// Defaults to `None` so idle sessions wake only at `heartbeat_interval_ms` or credential
    /// `expires_at_ms`. Set `Some(cap_ms)` in mock-clock tests where virtual time jumps ahead
    /// without real wall-clock time passing.
    pub expiry_check_cap_ms: Option<u64>,
}

impl Default for NodeTunnelHubConfig {
    fn default() -> Self {
        Self {
            heartbeat_interval_ms: DEFAULT_HEARTBEAT_INTERVAL_MS,
            idle_timeout_ms: None,
            stream_idle_timeout_ms: DEFAULT_STREAM_IDLE_TIMEOUT_MS,
            stream_total_timeout_ms: DEFAULT_STREAM_TOTAL_TIMEOUT_MS,
            expiry_check_cap_ms: None,
        }
    }
}

/// Multi-tenant mTLS WebSocket reverse-tunnel hub for local `kairem-node` inference workers.
#[derive(Clone)]
pub struct NodeTunnelHub {
    auth: Arc<RwLock<NodeAuthenticator>>,
    sessions: Arc<RwLock<HashMap<Uuid, Arc<NodeSession>>>>,
    affinity_key: PrefixAffinityKey,
    config: NodeTunnelHubConfig,
    clock: Arc<dyn Fn() -> u64 + Send + Sync>,
    next_generation: Arc<AtomicU64>,
    next_request_id: Arc<AtomicU64>,
}

impl fmt::Debug for NodeTunnelHub {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let active_sessions = self.sessions.read().map(|g| g.len()).unwrap_or(0);
        f.debug_struct("NodeTunnelHub")
            .field("active_sessions", &active_sessions)
            .field("heartbeat_interval_ms", &self.config.heartbeat_interval_ms)
            .field("idle_timeout_ms", &self.effective_idle_timeout_ms())
            .field(
                "stream_idle_timeout_ms",
                &self.config.stream_idle_timeout_ms,
            )
            .field(
                "stream_total_timeout_ms",
                &self.config.stream_total_timeout_ms,
            )
            .field("expiry_check_cap_ms", &self.config.expiry_check_cap_ms)
            .field("affinity_key", &self.affinity_key)
            .finish()
    }
}

impl NodeTunnelHub {
    /// Creates a new tunnel hub backed by `auth` and tenant-isolated `affinity_key`
    /// using [`NodeTunnelHubConfig::default`].
    #[must_use]
    pub fn new(auth: Arc<RwLock<NodeAuthenticator>>, affinity_key: PrefixAffinityKey) -> Self {
        Self::with_config(auth, affinity_key, NodeTunnelHubConfig::default())
    }

    /// Creates a new tunnel hub backed by `auth`, tenant-isolated `affinity_key`, and `config`.
    #[must_use]
    pub fn with_config(
        auth: Arc<RwLock<NodeAuthenticator>>,
        affinity_key: PrefixAffinityKey,
        config: NodeTunnelHubConfig,
    ) -> Self {
        Self {
            auth,
            sessions: Arc::new(RwLock::new(HashMap::new())),
            affinity_key,
            config: NodeTunnelHubConfig {
                heartbeat_interval_ms: config.heartbeat_interval_ms.max(1),
                idle_timeout_ms: config.idle_timeout_ms.map(|ms| ms.max(1)),
                stream_idle_timeout_ms: config.stream_idle_timeout_ms.max(1),
                stream_total_timeout_ms: config.stream_total_timeout_ms.max(1),
                expiry_check_cap_ms: config.expiry_check_cap_ms.map(|ms| ms.max(1)),
            },
            clock: Arc::new(default_clock_ms),
            next_generation: Arc::new(AtomicU64::new(0)),
            next_request_id: Arc::new(AtomicU64::new(0)),
        }
    }

    /// Overrides the wall clock used during node handshake token validity checks and
    /// active-session expiry enforcement.
    #[must_use]
    pub fn with_clock(mut self, clock: Arc<dyn Fn() -> u64 + Send + Sync>) -> Self {
        self.clock = clock;
        self
    }

    /// Overrides the advertised heartbeat interval in milliseconds (clamped to `>= 1`).
    #[must_use]
    pub fn with_heartbeat_interval_ms(mut self, interval_ms: u64) -> Self {
        self.config.heartbeat_interval_ms = interval_ms.max(1);
        self
    }

    /// Overrides the inbound idle liveness timeout in milliseconds (clamped to `>= 1`).
    ///
    /// When unset, defaults to `heartbeat_interval_ms.saturating_mul(3).max(1)`.
    #[must_use]
    pub fn with_idle_timeout_ms(mut self, timeout_ms: u64) -> Self {
        self.config.idle_timeout_ms = Some(timeout_ms.max(1));
        self
    }

    /// Overrides the per-stream chunk idle timeout in milliseconds (clamped to `>= 1`).
    #[must_use]
    pub fn with_stream_idle_timeout_ms(mut self, timeout_ms: u64) -> Self {
        self.config.stream_idle_timeout_ms = timeout_ms.max(1);
        self
    }

    /// Overrides the total wall-clock timeout per stream in milliseconds (clamped to `>= 1`).
    #[must_use]
    pub fn with_stream_total_timeout_ms(mut self, timeout_ms: u64) -> Self {
        self.config.stream_total_timeout_ms = timeout_ms.max(1);
        self
    }

    /// Overrides the optional upper bound on active-session expiry-check sleep in milliseconds.
    #[must_use]
    pub fn with_expiry_check_cap_ms(mut self, cap_ms: Option<u64>) -> Self {
        self.config.expiry_check_cap_ms = cap_ms.map(|ms| ms.max(1));
        self
    }

    fn effective_idle_timeout_ms(&self) -> u64 {
        self.config
            .idle_timeout_ms
            .unwrap_or_else(|| self.config.heartbeat_interval_ms.saturating_mul(3))
            .max(1)
    }

    /// Accepts an incoming mTLS stream, upgrades to WebSocket after verifying client certificate
    /// pinning and bearer `node_token`, registers the session, and spawns the WSS pump task.
    ///
    /// All authentication failures collapse into a single generic HTTP `401 Unauthorized`
    /// response with body `"unauthorized"` so a stolen token cannot probe validity without
    /// a matching mTLS certificate.
    pub async fn accept_mtls_connection<S>(
        &self,
        acceptor: &TlsAcceptor,
        stream: S,
    ) -> Result<VerifiedNodeIdentity, TunnelHubError>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let tls_stream = acceptor
            .accept(stream)
            .await
            .map_err(|_| TunnelHubError::Io)?;

        let cert_fp = {
            let (_, server_conn) = tls_stream.get_ref();
            let leaf_der = server_conn
                .peer_certificates()
                .and_then(|certs| certs.first())
                .ok_or(TunnelHubError::Unauthorized)?;
            ClientCertFingerprint::from_der(leaf_der.as_ref())
                .map_err(|_| TunnelHubError::Unauthorized)?
        };

        let mut ws_config = WebSocketConfig::default();
        ws_config.max_message_size = Some(MAX_TUNNEL_FRAME_BYTES);
        ws_config.max_frame_size = Some(MAX_TUNNEL_FRAME_BYTES);

        let auth = Arc::clone(&self.auth);
        let clock = Arc::clone(&self.clock);
        let mut verified_identity: Option<VerifiedNodeIdentity> = None;
        let mut auth_rejected = false;

        let ws_result = tokio_tungstenite::accept_hdr_async_with_config(
            tls_stream,
            |req: &WsRequest, resp: WsResponse| -> Result<WsResponse, WsErrorResponse> {
                let Some(token) = extract_single_bearer_token(req) else {
                    auth_rejected = true;
                    return Err(unauthorized_ws_response());
                };
                let Ok(guard) = auth.read() else {
                    auth_rejected = true;
                    return Err(unauthorized_ws_response());
                };
                let now_ms = clock();
                match guard.verify_handshake(token, &cert_fp, now_ms) {
                    Ok(identity) => {
                        verified_identity = Some(identity);
                        Ok(resp)
                    }
                    Err(_) => {
                        auth_rejected = true;
                        Err(unauthorized_ws_response())
                    }
                }
            },
            Some(ws_config),
        )
        .await;

        let ws_stream = match ws_result {
            Ok(ws) => ws,
            Err(_) if auth_rejected => return Err(TunnelHubError::Unauthorized),
            Err(_) => return Err(TunnelHubError::Io),
        };

        let identity = verified_identity.ok_or(TunnelHubError::Unauthorized)?;

        let generation = self.next_generation.fetch_add(1, Ordering::Relaxed) + 1;
        let session_id = format!("sess-{}-{generation}", identity.node_id().simple());
        let (priority_tx, priority_rx) = mpsc::channel(PRIORITY_CONTROL_QUEUE_CAPACITY);
        let (data_tx, data_rx) = mpsc::channel(OUTBOUND_DATA_QUEUE_CAPACITY);
        let (shutdown_tx, shutdown_rx) = watch::channel(ShutdownSignal::Running);

        let session = Arc::new(NodeSession {
            generation,
            session_id,
            node_id: identity.node_id(),
            tenant_id: identity.tenant_id(),
            scope: identity.scope().clone(),
            expires_at_ms: identity.expires_at_ms(),
            models: RwLock::new(Vec::new()),
            active_streams: Mutex::new(HashMap::new()),
            priority_tx,
            data_tx,
            shutdown_tx,
            closed: AtomicBool::new(false),
            pump_exited: AtomicBool::new(false),
            closed_notify: Notify::new(),
        });

        let previous_session = {
            let mut sessions_guard = self
                .sessions
                .write()
                .map_err(|_| TunnelHubError::Unauthorized)?;
            let revoked_in_race = self
                .auth
                .read()
                .map(|guard| guard.is_revoked(identity.node_id()))
                .unwrap_or(true);
            let expired_in_race = session.is_expired((self.clock)());
            if revoked_in_race || expired_in_race {
                drop(sessions_guard);
                let mut ws = ws_stream;
                let reason = if revoked_in_race {
                    String::from("revoked")
                } else {
                    String::from("credential expired")
                };
                let revoke = TunnelFrame::Revoke { reason };
                let _ = tokio::time::timeout(Duration::from_millis(REVOKE_CLOSE_WAIT_MS), async {
                    if let Ok(encoded) = revoke.encode_bytes() {
                        let _ = ws.send(Message::Binary(encoded.into())).await;
                    }
                    let _ = ws.send(Message::Close(None)).await;
                    let _ = ws.flush().await;
                })
                .await;
                return Err(TunnelHubError::Unauthorized);
            }
            sessions_guard.insert(identity.node_id(), Arc::clone(&session))
        };

        if let Some(old) = previous_session {
            old.trigger_close_only();
        }

        let sessions_ref = Arc::clone(&self.sessions);
        let heartbeat_interval_ms = self.config.heartbeat_interval_ms;
        let idle_timeout_ms = self.effective_idle_timeout_ms();
        let expiry_check_cap_ms = self.config.expiry_check_cap_ms;
        let clock_ref = Arc::clone(&self.clock);
        tokio::spawn(run_session_pump(
            ws_stream,
            session,
            sessions_ref,
            priority_rx,
            data_rx,
            shutdown_rx,
            heartbeat_interval_ms,
            idle_timeout_ms,
            expiry_check_cap_ms,
            clock_ref,
        ));

        Ok(identity)
    }

    /// Revokes `node_id` in [`NodeAuthenticator`], disconnects any active WSS session with a
    /// prioritized [`TunnelFrame::Revoke`], and fails all in-flight streams on that node.
    pub async fn revoke_node(&self, node_id: Uuid, reason: &str) -> bool {
        let auth_revoked = match self.auth.write() {
            Ok(mut guard) => guard.revoke_node(node_id),
            Err(_) => false,
        };

        let removed_session = match self.sessions.write() {
            Ok(mut guard) => guard.remove(&node_id),
            Err(_) => None,
        };

        if let Some(session) = removed_session {
            let notified = session.closed_notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            session.trigger_revoke(reason);
            if !session.pump_exited.load(Ordering::Acquire) {
                let _ = tokio::time::timeout(Duration::from_millis(REVOKE_CLOSE_WAIT_MS), notified)
                    .await;
            }
            return true;
        }

        auth_revoked
    }

    /// Returns all currently active nodes and their registered models for `tenant_id`,
    /// sorted deterministically by `node_id`.
    #[must_use]
    pub fn active_nodes_for_tenant(&self, tenant_id: Uuid) -> Vec<(Uuid, Vec<LocalModelSpec>)> {
        let Ok(guard) = self.sessions.read() else {
            return Vec::new();
        };
        let now_ms = (self.clock)();
        let mut nodes: Vec<(Uuid, Vec<LocalModelSpec>)> = guard
            .values()
            .filter(|session| {
                session.tenant_id == tenant_id
                    && !session.closed.load(Ordering::Acquire)
                    && !session.is_expired(now_ms)
            })
            .map(|session| (session.node_id, session.models_snapshot()))
            .collect();
        nodes.sort_by_key(|(node_id, _)| *node_id);
        nodes
    }

    /// Dispatches an inference stream strictly to an active node owned by `tenant_id`
    /// advertising `model_id` (`I-03`), with deterministic prefix-affinity selection,
    /// zero-DOM same-dialect fast-path (`I-05`), and `< 50ms` abort propagation (`I-08`).
    pub async fn dispatch_stream(
        &self,
        tenant_id: Uuid,
        model_id: &str,
        ingress_dialect: Dialect,
        payload: Vec<u8>,
        normalized_prefix: Option<&[u8]>,
        abort_signal: AbortSignal,
    ) -> Result<NodeStreamHandle, TunnelHubError> {
        if tenant_id.is_nil() {
            return Err(TunnelHubError::Unauthorized);
        }
        if model_id.is_empty() {
            return Err(TunnelHubError::ModelNotFound);
        }

        let (session, spec) = self.select_node(tenant_id, model_id, normalized_prefix)?;
        let target_dialect = spec.backend.dialect();
        if !matches!(target_dialect, Dialect::Ollama | Dialect::OpenAi) {
            return Err(TunnelHubError::UnsupportedDialect);
        }

        let outbound_payload = if ingress_dialect == target_dialect {
            // Lossless fast-path: pass payload untouched without JSON DOM parsing (I-05).
            payload
        } else {
            let route = GatewayRoute::direct(ingress_dialect, target_dialect);
            translate_request(&route, &payload)
                .map_err(TunnelHubError::Protocol)?
                .into_owned()
        };

        if outbound_payload.len() > MAX_TUNNEL_FRAME_BYTES {
            return Err(TunnelHubError::PayloadTooLarge);
        }
        verify_payload_model(&outbound_payload, model_id)
            .map_err(|_| TunnelHubError::ModelMismatch)?;

        let seq = self.next_request_id.fetch_add(1, Ordering::Relaxed) + 1;
        let request_id = format!("req-{}-{seq}", session.generation);

        let open_frame = TunnelFrame::StreamOpen {
            request_id: request_id.clone(),
            model_id: model_id.to_owned(),
            target_dialect,
            payload: outbound_payload,
        };
        let encoded_open = open_frame.encode_bytes().map_err(|err| match err {
            TunnelFrameError::FrameTooLarge { .. } => TunnelHubError::PayloadTooLarge,
            _ => TunnelHubError::Io,
        })?;

        let (chunk_tx, mut chunk_rx) = mpsc::channel::<Vec<u8>>(INBOUND_STREAM_QUEUE_CAPACITY);
        let (terminal_tx, terminal_rx) = oneshot::channel::<NodeTerminalEvent>();
        let (out_tx, out_rx) =
            mpsc::channel::<Result<Vec<u8>, TunnelHubError>>(CLIENT_STREAM_QUEUE_CAPACITY);
        let (local_abort, mut local_abort_signal) = abort_channel();
        let cancel_guard = Arc::new(StreamCancelGuard {
            session: Arc::clone(&session),
            request_id: request_id.clone(),
            finished: AtomicBool::new(false),
        });

        if abort_signal.is_aborted() {
            local_abort.abort();
            cancel_guard.mark_finished();
            return Ok(NodeStreamHandle {
                node_id: session.node_id,
                request_id,
                rx: out_rx,
                local_abort,
                cancel_guard,
            });
        }

        if session.is_expired((self.clock)()) {
            return Err(TunnelHubError::NodeDisconnected);
        }

        session.insert_active_stream(
            request_id.clone(),
            ActiveStreamEntry {
                chunk_tx,
                terminal_tx,
            },
        )?;

        if let Err(err) = session.data_tx.try_send(encoded_open) {
            session.remove_active_stream(&request_id);
            return Err(match err {
                mpsc::error::TrySendError::Full(_) => TunnelHubError::BackpressureFull,
                mpsc::error::TrySendError::Closed(_) => TunnelHubError::NodeDisconnected,
            });
        }

        let bridge_guard = Arc::clone(&cancel_guard);
        let mut caller_abort = abort_signal;
        let response_route = GatewayRoute::direct(target_dialect, ingress_dialect);
        let stream_idle_timeout = Duration::from_millis(self.config.stream_idle_timeout_ms);
        let stream_total_timeout = Duration::from_millis(self.config.stream_total_timeout_ms);
        tokio::spawn(async move {
            let mut translator = StreamTranslator::new(response_route);
            let now = tokio::time::Instant::now();
            let total_deadline = now
                .checked_add(stream_total_timeout)
                .unwrap_or_else(|| now + Duration::from_secs(365 * 24 * 3600));
            let mut idle_deadline = now
                .checked_add(stream_idle_timeout)
                .unwrap_or(total_deadline)
                .min(total_deadline);

            // Phase 1: Drain all buffered chunks before observing the out-of-band terminal event.
            loop {
                let step_deadline = idle_deadline.min(total_deadline);
                let step_sleep = tokio::time::sleep_until(step_deadline);
                tokio::pin!(step_sleep);
                let next_chunk = tokio::select! {
                    biased;
                    () = caller_abort.cancelled() => {
                        bridge_guard.cancel_if_active();
                        return;
                    }
                    () = local_abort_signal.cancelled() => {
                        bridge_guard.cancel_if_active();
                        return;
                    }
                    () = &mut step_sleep => {
                        bridge_guard.cancel_if_active();
                        tokio::select! {
                            biased;
                            () = caller_abort.cancelled() => {}
                            () = local_abort_signal.cancelled() => {}
                            _ = out_tx.send(Err(TunnelHubError::StreamTimeout)) => {}
                        }
                        return;
                    }
                    chunk = chunk_rx.recv() => chunk,
                };

                let Some(chunk) = next_chunk else {
                    break;
                };

                let translated = match translator.feed(&chunk) {
                    Ok(Cow::Borrowed(_)) => {
                        if chunk.is_empty() {
                            continue;
                        }
                        Ok(chunk)
                    }
                    Ok(Cow::Owned(bytes)) => {
                        if bytes.is_empty() {
                            continue;
                        }
                        Ok(bytes)
                    }
                    Err(err) => {
                        bridge_guard.cancel_if_active();
                        tokio::select! {
                            biased;
                            () = caller_abort.cancelled() => {}
                            () = local_abort_signal.cancelled() => {}
                            _ = out_tx.send(Err(TunnelHubError::Protocol(err))) => {}
                        }
                        return;
                    }
                };

                idle_deadline = tokio::time::Instant::now()
                    .checked_add(stream_idle_timeout)
                    .unwrap_or(total_deadline)
                    .min(total_deadline);

                let send_sleep = tokio::time::sleep_until(idle_deadline.min(total_deadline));
                tokio::pin!(send_sleep);
                let sent = tokio::select! {
                    biased;
                    () = caller_abort.cancelled() => {
                        bridge_guard.cancel_if_active();
                        return;
                    }
                    () = local_abort_signal.cancelled() => {
                        bridge_guard.cancel_if_active();
                        return;
                    }
                    () = &mut send_sleep => {
                        bridge_guard.cancel_if_active();
                        let _ = out_tx.try_send(Err(TunnelHubError::StreamTimeout));
                        return;
                    }
                    res = out_tx.send(translated) => res,
                };
                if sent.is_err() {
                    bridge_guard.cancel_if_active();
                    return;
                }
            }

            // Phase 2: All chunks drained; handle the out-of-band terminal event reliably.
            let step_sleep = tokio::time::sleep_until(idle_deadline.min(total_deadline));
            tokio::pin!(step_sleep);
            let terminal = tokio::select! {
                biased;
                () = caller_abort.cancelled() => {
                    bridge_guard.cancel_if_active();
                    return;
                }
                () = local_abort_signal.cancelled() => {
                    bridge_guard.cancel_if_active();
                    return;
                }
                () = &mut step_sleep => {
                    bridge_guard.cancel_if_active();
                    tokio::select! {
                        biased;
                        () = caller_abort.cancelled() => {}
                        () = local_abort_signal.cancelled() => {}
                        _ = out_tx.send(Err(TunnelHubError::StreamTimeout)) => {}
                    }
                    return;
                }
                res = terminal_rx => res.unwrap_or(NodeTerminalEvent::Disconnected),
            };

            bridge_guard.mark_finished();
            match terminal {
                NodeTerminalEvent::End => match translator.finish() {
                    Ok(tail) if !tail.is_empty() => {
                        tokio::select! {
                            biased;
                            () = caller_abort.cancelled() => {}
                            () = local_abort_signal.cancelled() => {}
                            _ = out_tx.send(Ok(tail)) => {}
                        }
                    }
                    Ok(_) => {}
                    Err(err) => {
                        tokio::select! {
                            biased;
                            () = caller_abort.cancelled() => {}
                            () = local_abort_signal.cancelled() => {}
                            _ = out_tx.send(Err(TunnelHubError::Protocol(err))) => {}
                        }
                    }
                },
                NodeTerminalEvent::Error { status, message } => {
                    tokio::select! {
                        biased;
                        () = caller_abort.cancelled() => {}
                        () = local_abort_signal.cancelled() => {}
                        _ = out_tx.send(Err(TunnelHubError::StreamFailed { status, message })) => {}
                    }
                }
                NodeTerminalEvent::BackpressureFull => {
                    tokio::select! {
                        biased;
                        () = caller_abort.cancelled() => {}
                        () = local_abort_signal.cancelled() => {}
                        _ = out_tx.send(Err(TunnelHubError::BackpressureFull)) => {}
                    }
                }
                NodeTerminalEvent::Disconnected => {
                    tokio::select! {
                        biased;
                        () = caller_abort.cancelled() => {}
                        () = local_abort_signal.cancelled() => {}
                        _ = out_tx.send(Err(TunnelHubError::NodeDisconnected)) => {}
                    }
                }
            }
        });

        Ok(NodeStreamHandle {
            node_id: session.node_id,
            request_id,
            rx: out_rx,
            local_abort,
            cancel_guard,
        })
    }

    /// Authenticates `http_req` strictly via [`crate::authenticate`] (`I-03`) and dispatches
    /// the inference stream exclusively to nodes owned by the verified tenant.
    #[allow(clippy::too_many_arguments)]
    pub async fn dispatch_http_stream<Body>(
        &self,
        auth: &Authenticator,
        http_req: &http::Request<Body>,
        model_id: &str,
        ingress_dialect: Dialect,
        payload: Vec<u8>,
        normalized_prefix: Option<&[u8]>,
        abort_signal: AbortSignal,
    ) -> Result<NodeStreamHandle, TunnelHubError> {
        let ctx = crate::authenticate(auth, http_req).ok_or(TunnelHubError::Unauthorized)?;
        self.dispatch_stream(
            ctx.tenant(),
            model_id,
            ingress_dialect,
            payload,
            normalized_prefix,
            abort_signal,
        )
        .await
    }

    fn select_node(
        &self,
        tenant_id: Uuid,
        model_id: &str,
        normalized_prefix: Option<&[u8]>,
    ) -> Result<(Arc<NodeSession>, LocalModelSpec), TunnelHubError> {
        let guard = self
            .sessions
            .read()
            .map_err(|_| TunnelHubError::NodeDisconnected)?;
        let now_ms = (self.clock)();

        let mut candidates: Vec<(Arc<NodeSession>, LocalModelSpec)> = guard
            .values()
            .filter(|session| {
                session.tenant_id == tenant_id
                    && !session.closed.load(Ordering::Acquire)
                    && !session.is_expired(now_ms)
            })
            .filter_map(|session| {
                session
                    .find_model(model_id)
                    .map(|spec| (Arc::clone(session), spec))
            })
            .collect();
        drop(guard);

        if candidates.is_empty() {
            return Err(TunnelHubError::ModelNotFound);
        }

        if let Some(prefix) = normalized_prefix {
            let fp = prefix_fingerprint(&self.affinity_key, tenant_id.into_bytes(), prefix);
            candidates.sort_by_cached_key(|(session, _)| {
                let score = affinity_score(
                    &fp,
                    AFFINITY_PROVIDER_ID,
                    &session.node_id.to_string(),
                    AFFINITY_NODE_WEIGHT,
                );
                (Reverse(score), session.node_id)
            });
        } else {
            candidates.sort_by_key(|(session, _)| session.node_id);
        }

        Ok(candidates.remove(0))
    }
}

pub(crate) fn compute_expiry_check_wait_ms(
    remaining_ms: u64,
    heartbeat_interval_ms: u64,
    cap_ms: Option<u64>,
) -> u64 {
    let wait_ms = remaining_ms.min(heartbeat_interval_ms.max(1)).max(1);
    match cap_ms {
        Some(cap) => wait_ms.min(cap.max(1)),
        None => wait_ms,
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_session_pump<S>(
    ws_stream: tokio_tungstenite::WebSocketStream<tokio_rustls::server::TlsStream<S>>,
    session: Arc<NodeSession>,
    sessions: Arc<RwLock<HashMap<Uuid, Arc<NodeSession>>>>,
    mut priority_rx: mpsc::Receiver<PriorityFrame>,
    mut data_rx: mpsc::Receiver<Vec<u8>>,
    shutdown_rx: watch::Receiver<ShutdownSignal>,
    heartbeat_interval_ms: u64,
    idle_timeout_ms: u64,
    expiry_check_cap_ms: Option<u64>,
    clock: Arc<dyn Fn() -> u64 + Send + Sync>,
) where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (mut ws_sink, mut ws_reader) = ws_stream.split();
    let mut reader_shutdown = shutdown_rx.clone();
    let mut writer_shutdown = shutdown_rx;

    let reader_session = Arc::clone(&session);
    let reader_clock = Arc::clone(&clock);
    let idle_timeout = Duration::from_millis(idle_timeout_ms.max(1));
    let reader_task = async move {
        let mut inactivity_deadline = tokio::time::Instant::now() + idle_timeout;
        loop {
            if reader_shutdown.borrow_and_update().is_stopped() {
                break;
            }
            let now_ms = reader_clock();
            if reader_session.is_expired(now_ms) {
                reader_session.trigger_revoke("credential expired");
                break;
            }
            let remaining_ms = reader_session.expires_at_ms.saturating_sub(now_ms);
            let expiry_check_ms = compute_expiry_check_wait_ms(
                remaining_ms,
                heartbeat_interval_ms,
                expiry_check_cap_ms,
            );
            let inactivity_sleep = tokio::time::sleep_until(inactivity_deadline);
            let expiry_sleep = tokio::time::sleep(Duration::from_millis(expiry_check_ms));
            tokio::pin!(inactivity_sleep);
            tokio::pin!(expiry_sleep);

            let next_msg = tokio::select! {
                biased;
                res = reader_shutdown.changed() => {
                    if res.is_err() || reader_shutdown.borrow_and_update().is_stopped() {
                        break;
                    }
                    continue;
                }
                () = &mut inactivity_sleep => {
                    reader_session.trigger_close_only();
                    break;
                }
                () = &mut expiry_sleep => {
                    if reader_session.is_expired(reader_clock()) {
                        reader_session.trigger_revoke("credential expired");
                        break;
                    }
                    continue;
                }
                msg = ws_reader.next() => msg,
            };

            let Some(msg_res) = next_msg else {
                break;
            };

            if reader_session.is_expired(reader_clock()) {
                reader_session.trigger_revoke("credential expired");
                break;
            }

            match msg_res {
                Ok(Message::Binary(bytes)) => match TunnelFrame::decode_bytes(bytes.as_slice()) {
                    Ok(frame) => {
                        inactivity_deadline = tokio::time::Instant::now() + idle_timeout;
                        if !handle_inbound_frame(&reader_session, frame, heartbeat_interval_ms) {
                            break;
                        }
                    }
                    Err(_) => {
                        reader_session.trigger_close_only();
                        break;
                    }
                },
                Ok(Message::Ping(payload)) => {
                    inactivity_deadline = tokio::time::Instant::now() + idle_timeout;
                    if !reader_session
                        .try_send_priority(PriorityFrame::Pong(payload.as_slice().to_vec()))
                    {
                        reader_session.trigger_close_only();
                        break;
                    }
                }
                Ok(Message::Pong(_)) => {
                    inactivity_deadline = tokio::time::Instant::now() + idle_timeout;
                }
                Ok(Message::Close(_)) => break,
                Ok(Message::Text(_)) | Ok(Message::Frame(_)) => {
                    reader_session.trigger_close_only();
                    break;
                }
                Err(_) => break,
            }
        }
        reader_session.signal_close_if_running();
    };

    let writer_session = Arc::clone(&session);
    let writer_clock = clock;
    let writer_task = async move {
        let mut heartbeat_seq: u64 = 0;
        let mut heartbeat_interval =
            tokio::time::interval(Duration::from_millis(heartbeat_interval_ms.max(1)));
        heartbeat_interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        // Consume the immediate first tick so the first heartbeat fires after one full interval.
        heartbeat_interval.tick().await;

        loop {
            let current_shutdown = writer_shutdown.borrow_and_update().clone();
            if current_shutdown.is_stopped() {
                flush_shutdown_signal(&mut ws_sink, current_shutdown).await;
                break;
            }

            enum Outbound {
                Shutdown(ShutdownSignal),
                Priority(PriorityFrame),
                Heartbeat,
                Data(Vec<u8>),
            }

            let next = tokio::select! {
                biased;
                res = writer_shutdown.changed() => {
                    match res {
                        Ok(()) => Outbound::Shutdown(writer_shutdown.borrow_and_update().clone()),
                        Err(_) => Outbound::Shutdown(ShutdownSignal::CloseOnly),
                    }
                }
                Some(prio) = priority_rx.recv() => Outbound::Priority(prio),
                _ = heartbeat_interval.tick() => Outbound::Heartbeat,
                Some(bytes) = data_rx.recv() => Outbound::Data(bytes),
                else => Outbound::Shutdown(ShutdownSignal::CloseOnly),
            };

            match next {
                Outbound::Shutdown(ShutdownSignal::Running) => {}
                Outbound::Shutdown(signal) => {
                    flush_shutdown_signal(&mut ws_sink, signal).await;
                    break;
                }
                Outbound::Priority(PriorityFrame::Encoded(bytes)) => {
                    if !send_or_shutdown(
                        &mut ws_sink,
                        &mut writer_shutdown,
                        Message::Binary(bytes.into()),
                    )
                    .await
                    {
                        break;
                    }
                }
                Outbound::Priority(PriorityFrame::Pong(payload)) => {
                    if !send_or_shutdown(
                        &mut ws_sink,
                        &mut writer_shutdown,
                        Message::Pong(payload.into()),
                    )
                    .await
                    {
                        break;
                    }
                }
                Outbound::Heartbeat => {
                    let now_ms = writer_clock();
                    if writer_session.is_expired(now_ms) {
                        writer_session.trigger_revoke("credential expired");
                        continue;
                    }
                    heartbeat_seq = heartbeat_seq.wrapping_add(1);
                    let hb = TunnelFrame::Heartbeat {
                        seq: heartbeat_seq,
                        timestamp_ms: now_ms,
                    };
                    if let Ok(encoded) = hb.encode_bytes()
                        && !send_or_shutdown(
                            &mut ws_sink,
                            &mut writer_shutdown,
                            Message::Binary(encoded.into()),
                        )
                        .await
                    {
                        break;
                    }
                }
                Outbound::Data(bytes) => {
                    if !send_or_shutdown(
                        &mut ws_sink,
                        &mut writer_shutdown,
                        Message::Binary(bytes.into()),
                    )
                    .await
                    {
                        break;
                    }
                }
            }
        }
        writer_session.signal_close_if_running();
    };

    tokio::join!(reader_task, writer_task);

    session.fail_all_streams();
    if let Ok(mut guard) = sessions.write()
        && guard
            .get(&session.node_id)
            .is_some_and(|existing| existing.generation == session.generation)
    {
        guard.remove(&session.node_id);
    }
    session.pump_exited.store(true, Ordering::Release);
    session.closed_notify.notify_waiters();
}

async fn flush_shutdown_signal<W>(ws_sink: &mut W, signal: ShutdownSignal)
where
    W: futures_util::Sink<Message> + Unpin,
{
    let _ = tokio::time::timeout(Duration::from_millis(REVOKE_CLOSE_WAIT_MS), async {
        if let ShutdownSignal::Revoke(bytes) = signal {
            let _ = ws_sink.send(Message::Binary(bytes.into())).await;
        }
        let _ = ws_sink.send(Message::Close(None)).await;
        let _ = ws_sink.flush().await;
    })
    .await;
}

async fn send_or_shutdown<W>(
    ws_sink: &mut W,
    writer_shutdown: &mut watch::Receiver<ShutdownSignal>,
    msg: Message,
) -> bool
where
    W: futures_util::Sink<Message> + Unpin,
{
    tokio::select! {
        biased;
        res = writer_shutdown.changed() => {
            let signal = match res {
                Ok(()) => writer_shutdown.borrow_and_update().clone(),
                Err(_) => ShutdownSignal::CloseOnly,
            };
            flush_shutdown_signal(ws_sink, signal).await;
            false
        }
        res = ws_sink.send(msg) => res.is_ok(),
    }
}

/// Processes a validated inbound frame from the node. Returns `false` if the session must close.
fn handle_inbound_frame(
    session: &Arc<NodeSession>,
    frame: TunnelFrame,
    heartbeat_interval_ms: u64,
) -> bool {
    match frame {
        TunnelFrame::RegisterModels { models } => {
            if !models
                .iter()
                .all(|spec| session.scope.allows_model(&spec.model_id))
            {
                session.trigger_revoke("unauthorized model scope");
                return false;
            }
            let accepted_models = models.len();
            session.set_models(models);
            if !session.send_priority_frame(&TunnelFrame::Ack {
                session_id: session.session_id.clone(),
                heartbeat_interval_ms,
                accepted_models,
            }) {
                session.trigger_close_only();
                return false;
            }
            true
        }
        TunnelFrame::Heartbeat { seq, .. } => {
            if !session.send_priority_frame(&TunnelFrame::HeartbeatAck { seq }) {
                session.trigger_close_only();
                return false;
            }
            true
        }
        TunnelFrame::HeartbeatAck { seq: _ } => true,
        TunnelFrame::StreamChunk { request_id, chunk } => {
            match session.route_chunk(&request_id, chunk) {
                ChunkRoute::Delivered | ChunkRoute::Missing => true,
                ChunkRoute::Full(entry) => {
                    let _ = entry.terminal_tx.send(NodeTerminalEvent::BackpressureFull);
                    drop(entry.chunk_tx);
                    if !session.send_priority_frame(&TunnelFrame::StreamCancel { request_id }) {
                        session.trigger_close_only();
                        return false;
                    }
                    true
                }
                ChunkRoute::Closed => {
                    if !session.send_priority_frame(&TunnelFrame::StreamCancel { request_id }) {
                        session.trigger_close_only();
                        return false;
                    }
                    true
                }
            }
        }
        TunnelFrame::StreamEnd { request_id, .. } => {
            if let Some(entry) = session.remove_active_stream(&request_id) {
                let _ = entry.terminal_tx.send(NodeTerminalEvent::End);
                drop(entry.chunk_tx);
            }
            true
        }
        TunnelFrame::StreamError {
            request_id,
            status,
            message,
        } => {
            if let Some(entry) = session.remove_active_stream(&request_id) {
                let _ = entry
                    .terminal_tx
                    .send(NodeTerminalEvent::Error { status, message });
                drop(entry.chunk_tx);
            }
            true
        }
        TunnelFrame::Ack { .. }
        | TunnelFrame::StreamOpen { .. }
        | TunnelFrame::StreamCancel { .. }
        | TunnelFrame::Revoke { .. } => {
            session.trigger_close_only();
            false
        }
    }
}

fn extract_single_bearer_token(req: &WsRequest) -> Option<&[u8]> {
    let mut headers = req.headers().get_all(AUTHORIZATION).iter();
    let header_value = headers.next()?;
    if headers.next().is_some() {
        return None;
    }
    crate::parse_bearer_token(header_value)
}

fn unauthorized_ws_response() -> WsErrorResponse {
    Response::builder()
        .status(StatusCode::UNAUTHORIZED)
        .header(CONTENT_TYPE, "text/plain; charset=utf-8")
        .body(Some(String::from("unauthorized")))
        .expect("valid static 401 unauthorized response")
}

fn sanitize_revoke_reason(reason: &str) -> String {
    let filtered: String = reason
        .chars()
        .filter(|ch| !ch.is_control())
        .take(MAX_ERROR_MESSAGE_LEN)
        .collect();
    let trimmed = filtered.trim();
    if trimmed.is_empty() {
        String::from("revoked")
    } else {
        trimmed.to_owned()
    }
}

fn default_clock_ms() -> u64 {
    let Ok(duration) = SystemTime::now().duration_since(UNIX_EPOCH) else {
        return 0;
    };
    u64::try_from(duration.as_millis()).unwrap_or(u64::MAX)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compute_expiry_check_wait_ms_respects_production_and_optional_cap() {
        assert_eq!(
            compute_expiry_check_wait_ms(3_600_000, 15_000, None),
            15_000
        );
        assert_eq!(compute_expiry_check_wait_ms(120, 15_000, None), 120);
        assert_eq!(compute_expiry_check_wait_ms(0, 15_000, None), 1);
        assert_eq!(
            compute_expiry_check_wait_ms(3_600_000, 15_000, Some(25)),
            25
        );
        assert_eq!(compute_expiry_check_wait_ms(10, 15_000, Some(25)), 10);
        assert_eq!(compute_expiry_check_wait_ms(3_600_000, 15_000, Some(0)), 1);
        assert_eq!(compute_expiry_check_wait_ms(500, 0, None), 1);
    }

    #[test]
    fn node_tunnel_hub_config_default_disables_expiry_check_cap() {
        let cfg = NodeTunnelHubConfig::default();
        assert_eq!(cfg.expiry_check_cap_ms, None);
        assert_eq!(cfg.heartbeat_interval_ms, DEFAULT_HEARTBEAT_INTERVAL_MS);
        assert_eq!(cfg.idle_timeout_ms, None);
        assert_eq!(cfg.stream_idle_timeout_ms, DEFAULT_STREAM_IDLE_TIMEOUT_MS);
        assert_eq!(cfg.stream_total_timeout_ms, DEFAULT_STREAM_TOTAL_TIMEOUT_MS);
    }
}
