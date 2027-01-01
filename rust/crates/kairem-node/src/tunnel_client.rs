//! Outbound-only mTLS WebSocket reverse-tunnel client for `kairem-node` (ADR-007, I-01, I-02, I-08, I-11).

use std::collections::HashMap;
use std::fmt;
use std::sync::Arc;
use std::time::Duration;

use futures_util::{SinkExt, StreamExt};
use http::header::{AUTHORIZATION, HeaderValue};
use kairem_ir::tunnel::{
    MAX_TUNNEL_FRAME_BYTES, TunnelFrame, TunnelFrameError, verify_payload_model,
};
use rustls::{ClientConfig, RootCertStore};
use tokio::net::TcpStream;
use tokio::sync::{mpsc, watch};
use tokio::task::JoinHandle;
use tokio::time::Instant;
use tokio_rustls::TlsConnector;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::protocol::WebSocketConfig;
use tokio_tungstenite::tungstenite::{Error as WsError, Message};
use zeroize::Zeroizing;

use crate::config::{NodeConfig, compute_reconnect_delay_ms};
use crate::local_bridge::stream_local_inference_with_timeouts;

const CONNECT_TIMEOUT_MS: u64 = 10_000;
const REGISTRATION_TIMEOUT_SECS: u64 = 10;
const CONTROL_CHANNEL_CAPACITY: usize = 64;
const DATA_CHANNEL_CAPACITY: usize = 256;
const BRIDGE_CHUNK_CHANNEL_CAPACITY: usize = 16;
const CLOSE_FLUSH_TIMEOUT_MS: u64 = 100;
const DEFAULT_MIN_STABLE_SESSION_MS: u64 = 5_000;

/// Redacted errors produced by [`NodeTunnelClient`] (`I-01`, `I-02`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum NodeClientError {
    InvalidTlsConfig,
    ConnectFailed,
    HandshakeFailed,
    UnexpectedFrame,
    Disconnected,
    Io,
}

impl fmt::Display for NodeClientError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidTlsConfig => f.write_str("invalid mTLS client configuration"),
            Self::ConnectFailed => f.write_str("failed to establish outbound TCP connection"),
            Self::HandshakeFailed => f.write_str("mTLS or WebSocket tunnel handshake failed"),
            Self::UnexpectedFrame => f.write_str("received unexpected tunnel protocol frame"),
            Self::Disconnected => f.write_str("gateway tunnel session disconnected"),
            Self::Io => f.write_str("tunnel transport I/O error"),
        }
    }
}

impl std::error::Error for NodeClientError {}

/// Terminal non-retryable exit reason returned by [`NodeTunnelClient`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum NodeExitReason {
    Shutdown,
    Revoked { reason: String },
    AuthRejected,
}

/// Builds a fail-closed `rustls::ClientConfig` enforcing server CA verification and mTLS
/// client certificate authentication using the workspace `ring` crypto provider.
pub fn build_mtls_client_config(config: &NodeConfig) -> Result<Arc<ClientConfig>, NodeClientError> {
    if config.client_cert_chain().is_empty() || config.gateway_ca_roots().is_empty() {
        return Err(NodeClientError::InvalidTlsConfig);
    }

    // rustls 0.23.49 marks ring::default_provider deprecated due to lack of post-quantum algorithms;
    // the workspace standardizes on ring 0.17 to avoid pulling aws-lc-rs C/assembly dependencies.
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());

    let mut roots = RootCertStore::empty();
    for cert in config.gateway_ca_roots() {
        roots
            .add(cert.clone())
            .map_err(|_| NodeClientError::InvalidTlsConfig)?;
    }

    let client_key = config
        .build_private_key_der()
        .map_err(|_| NodeClientError::InvalidTlsConfig)?;

    let tls_cfg = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|_| NodeClientError::InvalidTlsConfig)?
        .with_root_certificates(roots)
        .with_client_auth_cert(config.client_cert_chain().to_vec(), client_key)
        .map_err(|_| NodeClientError::InvalidTlsConfig)?;

    Ok(Arc::new(tls_cfg))
}

enum ControlOutbound {
    Frame(Vec<u8>),
    Pong(Vec<u8>),
}

struct DoneGuard {
    request_id: String,
    seq: u64,
    done_tx: mpsc::UnboundedSender<(String, u64)>,
}

impl Drop for DoneGuard {
    fn drop(&mut self) {
        let _ = self
            .done_tx
            .send((std::mem::take(&mut self.request_id), self.seq));
    }
}

/// Outbound-only mTLS WebSocket reverse-tunnel client (`I-11`).
///
/// Opens zero listening sockets and bridges gateway `StreamOpen` frames strictly to configured
/// loopback local inference backends.
pub struct NodeTunnelClient {
    config: NodeConfig,
    tls_config: Arc<ClientConfig>,
    min_stable_session: Duration,
}

impl fmt::Debug for NodeTunnelClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NodeTunnelClient")
            .field("config", &self.config)
            .field("min_stable_session", &self.min_stable_session)
            .finish()
    }
}

impl NodeTunnelClient {
    /// Validates the mTLS client credentials and constructs a new [`NodeTunnelClient`].
    pub fn new(config: NodeConfig) -> Result<Self, NodeClientError> {
        let tls_config = build_mtls_client_config(&config)?;
        Ok(Self {
            config,
            tls_config,
            min_stable_session: Duration::from_millis(DEFAULT_MIN_STABLE_SESSION_MS),
        })
    }

    /// Overrides the minimum post-registration session lifetime required before resetting
    /// the reconnect backoff attempt counter (clamped to `>= 1ms`).
    #[must_use]
    pub fn with_min_stable_session_ms(mut self, duration_ms: u64) -> Self {
        self.min_stable_session = Duration::from_millis(duration_ms.max(1));
        self
    }

    /// Returns the validated node configuration.
    #[must_use]
    pub fn config(&self) -> &NodeConfig {
        &self.config
    }

    /// Executes a single outbound mTLS WSS session until shutdown, revocation, auth rejection,
    /// or transport disconnect.
    pub async fn run_once(
        &self,
        shutdown_rx: &mut watch::Receiver<bool>,
    ) -> Result<NodeExitReason, NodeClientError> {
        let (outcome, _registered_duration) = self.run_once_inner(shutdown_rx).await;
        outcome
    }

    /// Runs [`Self::run_once`] in a reconnect loop with bounded saturating exponential backoff.
    ///
    /// Immediately terminates without retrying on `Shutdown`, `Revoked`, or `AuthRejected`.
    /// Resets the backoff attempt counter only after a session completed registration and
    /// remained connected for at least the configured minimum stability duration.
    pub async fn run_with_reconnect(
        &self,
        mut shutdown_rx: watch::Receiver<bool>,
    ) -> Result<NodeExitReason, NodeClientError> {
        let mut attempt: u32 = 0;

        loop {
            if *shutdown_rx.borrow() {
                return Ok(NodeExitReason::Shutdown);
            }

            let (outcome, registered_duration) = self.run_once_inner(&mut shutdown_rx).await;
            match outcome {
                Ok(reason) => return Ok(reason),
                Err(_) => {
                    if *shutdown_rx.borrow() {
                        return Ok(NodeExitReason::Shutdown);
                    }
                    if registered_duration.is_some_and(|dur| dur >= self.min_stable_session) {
                        attempt = 0;
                    }
                    let delay_ms = compute_reconnect_delay_ms(
                        attempt,
                        self.config.reconnect_base_ms(),
                        self.config.reconnect_max_ms(),
                    );
                    attempt = attempt.saturating_add(1);

                    let sleep = tokio::time::sleep(Duration::from_millis(delay_ms));
                    tokio::pin!(sleep);
                    tokio::select! {
                        biased;
                        () = wait_shutdown(&mut shutdown_rx) => {
                            return Ok(NodeExitReason::Shutdown);
                        }
                        () = &mut sleep => {}
                    }
                }
            }
        }
    }

    async fn run_once_inner(
        &self,
        shutdown_rx: &mut watch::Receiver<bool>,
    ) -> (Result<NodeExitReason, NodeClientError>, Option<Duration>) {
        if *shutdown_rx.borrow() {
            return (Ok(NodeExitReason::Shutdown), None);
        }

        // 1. Outbound TCP connect + mTLS handshake (bounded by CONNECT_TIMEOUT_MS).
        let connect_deadline = Instant::now() + Duration::from_millis(CONNECT_TIMEOUT_MS);
        let tcp = {
            let timeout_sleep = tokio::time::sleep_until(connect_deadline);
            tokio::pin!(timeout_sleep);
            tokio::select! {
                biased;
                () = wait_shutdown(shutdown_rx) => {
                    return (Ok(NodeExitReason::Shutdown), None);
                }
                () = &mut timeout_sleep => {
                    return (Err(NodeClientError::ConnectFailed), None);
                }
                res = TcpStream::connect((self.config.gateway().host(), self.config.gateway().port())) => {
                    match res {
                        Ok(stream) => stream,
                        Err(_) => return (Err(NodeClientError::ConnectFailed), None),
                    }
                }
            }
        };
        let _ = tcp.set_nodelay(true);

        let sni = match self.config.gateway().effective_server_name() {
            Ok(name) => name,
            Err(_) => return (Err(NodeClientError::InvalidTlsConfig), None),
        };
        let connector = TlsConnector::from(Arc::clone(&self.tls_config));
        let tls_stream = {
            let timeout_sleep = tokio::time::sleep_until(connect_deadline);
            tokio::pin!(timeout_sleep);
            tokio::select! {
                biased;
                () = wait_shutdown(shutdown_rx) => {
                    return (Ok(NodeExitReason::Shutdown), None);
                }
                () = &mut timeout_sleep => {
                    return (Err(NodeClientError::HandshakeFailed), None);
                }
                res = connector.connect(sni, tcp) => {
                    match res {
                        Ok(stream) => stream,
                        Err(_) => return (Err(NodeClientError::HandshakeFailed), None),
                    }
                }
            }
        };

        // 2. Build WebSocket upgrade request with Authorization: Bearer <token>.
        let mut req = match self.config.gateway().url().into_client_request() {
            Ok(req) => req,
            Err(_) => return (Err(NodeClientError::HandshakeFailed), None),
        };
        let bearer = Zeroizing::new(format!("Bearer {}", self.config.node_token()));
        let auth_val = match HeaderValue::from_str(&bearer) {
            Ok(val) => val,
            Err(_) => return (Err(NodeClientError::HandshakeFailed), None),
        };
        req.headers_mut().insert(AUTHORIZATION, auth_val);
        drop(bearer);

        let mut ws_config = WebSocketConfig::default();
        ws_config.max_message_size = Some(MAX_TUNNEL_FRAME_BYTES);
        ws_config.max_frame_size = Some(MAX_TUNNEL_FRAME_BYTES);

        // 3. Perform WebSocket upgrade over mTLS stream (bounded by CONNECT_TIMEOUT_MS).
        let mut ws_stream = {
            let timeout_sleep = tokio::time::sleep_until(connect_deadline);
            tokio::pin!(timeout_sleep);
            tokio::select! {
                biased;
                () = wait_shutdown(shutdown_rx) => {
                    return (Ok(NodeExitReason::Shutdown), None);
                }
                () = &mut timeout_sleep => {
                    return (Err(NodeClientError::HandshakeFailed), None);
                }
                res = tokio_tungstenite::client_async_with_config(req, tls_stream, Some(ws_config)) => {
                    match res {
                        Ok((ws, _resp)) => ws,
                        Err(WsError::Http(resp)) if matches!(resp.status().as_u16(), 401 | 403) => {
                            return (Ok(NodeExitReason::AuthRejected), None);
                        }
                        Err(_) => return (Err(NodeClientError::HandshakeFailed), None),
                    }
                }
            }
        };

        // 4. Register models and await Ack (bounded 10s timeout).
        let register_frame = TunnelFrame::RegisterModels {
            models: self.config.models().to_vec(),
        };
        let Ok(encoded_register) = register_frame.encode_bytes() else {
            return (Err(NodeClientError::HandshakeFailed), None);
        };
        if ws_stream
            .send(Message::Binary(encoded_register.into()))
            .await
            .is_err()
            || ws_stream.flush().await.is_err()
        {
            return (Err(NodeClientError::Disconnected), None);
        }

        let reg_deadline = Instant::now() + Duration::from_secs(REGISTRATION_TIMEOUT_SECS);
        let ack_heartbeat_interval_ms = loop {
            let reg_sleep = tokio::time::sleep_until(reg_deadline);
            tokio::pin!(reg_sleep);
            let next = tokio::select! {
                biased;
                () = wait_shutdown(shutdown_rx) => {
                    send_bounded_close(&mut ws_stream).await;
                    return (Ok(NodeExitReason::Shutdown), None);
                }
                () = &mut reg_sleep => {
                    send_bounded_close(&mut ws_stream).await;
                    return (Err(NodeClientError::HandshakeFailed), None);
                }
                msg = ws_stream.next() => msg,
            };

            match next {
                Some(Ok(Message::Binary(bytes))) => {
                    match TunnelFrame::decode_bytes(bytes.as_slice()) {
                        Ok(TunnelFrame::Ack {
                            heartbeat_interval_ms,
                            ..
                        }) => break heartbeat_interval_ms,
                        Ok(TunnelFrame::Heartbeat { seq, .. }) => {
                            let ack = TunnelFrame::HeartbeatAck { seq };
                            let Ok(encoded) = ack.encode_bytes() else {
                                send_bounded_close(&mut ws_stream).await;
                                return (Err(NodeClientError::UnexpectedFrame), None);
                            };
                            let send_res = tokio::select! {
                                biased;
                                () = wait_shutdown(shutdown_rx) => {
                                    send_bounded_close(&mut ws_stream).await;
                                    return (Ok(NodeExitReason::Shutdown), None);
                                }
                                () = &mut reg_sleep => {
                                    send_bounded_close(&mut ws_stream).await;
                                    return (Err(NodeClientError::HandshakeFailed), None);
                                }
                                res = async {
                                    ws_stream.send(Message::Binary(encoded.into())).await?;
                                    ws_stream.flush().await
                                } => res,
                            };
                            if send_res.is_err() {
                                return (Err(NodeClientError::Disconnected), None);
                            }
                        }
                        Ok(TunnelFrame::Revoke { reason }) => {
                            send_bounded_close(&mut ws_stream).await;
                            return (Ok(NodeExitReason::Revoked { reason }), None);
                        }
                        Ok(_) | Err(_) => {
                            send_bounded_close(&mut ws_stream).await;
                            return (Err(NodeClientError::UnexpectedFrame), None);
                        }
                    }
                }
                Some(Ok(Message::Ping(payload))) => {
                    let send_res = tokio::select! {
                        biased;
                        () = wait_shutdown(shutdown_rx) => {
                            send_bounded_close(&mut ws_stream).await;
                            return (Ok(NodeExitReason::Shutdown), None);
                        }
                        () = &mut reg_sleep => {
                            send_bounded_close(&mut ws_stream).await;
                            return (Err(NodeClientError::HandshakeFailed), None);
                        }
                        res = ws_stream.send(Message::Pong(payload)) => res,
                    };
                    if send_res.is_err() {
                        return (Err(NodeClientError::Disconnected), None);
                    }
                }
                Some(Ok(Message::Pong(_))) => {}
                Some(Ok(Message::Close(_))) | Some(Err(_)) | None => {
                    return (Err(NodeClientError::Disconnected), None);
                }
                Some(Ok(Message::Text(_))) | Some(Ok(Message::Frame(_))) => {
                    send_bounded_close(&mut ws_stream).await;
                    return (Err(NodeClientError::UnexpectedFrame), None);
                }
            }
        };

        let registered_at = Instant::now();

        // 5. Run multiplexed session loop with prioritized control channel and abortable local bridges.
        let (mut ws_sink, mut ws_reader) = ws_stream.split();
        let (control_tx, mut control_rx) =
            mpsc::channel::<ControlOutbound>(CONTROL_CHANNEL_CAPACITY);
        let (data_tx, mut data_rx) = mpsc::channel::<Vec<u8>>(DATA_CHANNEL_CAPACITY);
        let (done_tx, mut done_rx) = mpsc::unbounded_channel::<(String, u64)>();
        let (writer_stop_tx, mut writer_stop_rx) = watch::channel(false);
        let (writer_closed_tx, mut writer_closed_rx) = watch::channel(false);

        let writer_handle = tokio::spawn(async move {
            loop {
                if *writer_stop_rx.borrow() {
                    flush_bounded_close(&mut ws_sink).await;
                    break;
                }

                enum Outbound {
                    Stop,
                    Control(ControlOutbound),
                    Data(Vec<u8>),
                }

                let next = tokio::select! {
                    biased;
                    res = writer_stop_rx.changed() => {
                        if res.is_err() || *writer_stop_rx.borrow_and_update() {
                            Outbound::Stop
                        } else {
                            continue;
                        }
                    }
                    Some(ctrl) = control_rx.recv() => Outbound::Control(ctrl),
                    Some(bytes) = data_rx.recv() => Outbound::Data(bytes),
                    else => Outbound::Stop,
                };

                match next {
                    Outbound::Stop => {
                        flush_bounded_close(&mut ws_sink).await;
                        break;
                    }
                    Outbound::Control(ControlOutbound::Frame(bytes)) => {
                        if !send_or_stop(
                            &mut ws_sink,
                            &mut writer_stop_rx,
                            Message::Binary(bytes.into()),
                        )
                        .await
                        {
                            break;
                        }
                    }
                    Outbound::Control(ControlOutbound::Pong(payload)) => {
                        if !send_or_stop(
                            &mut ws_sink,
                            &mut writer_stop_rx,
                            Message::Pong(payload.into()),
                        )
                        .await
                        {
                            break;
                        }
                    }
                    Outbound::Data(bytes) => {
                        if !send_or_stop(
                            &mut ws_sink,
                            &mut writer_stop_rx,
                            Message::Binary(bytes.into()),
                        )
                        .await
                        {
                            break;
                        }
                    }
                }
            }
            let _ = writer_closed_tx.send(true);
        });
        let writer_abort = writer_handle.abort_handle();

        let mut active_streams: HashMap<String, (u64, JoinHandle<()>)> = HashMap::new();
        let mut next_stream_seq: u64 = 0;
        let heartbeat_timeout = Duration::from_millis(effective_inactivity_timeout_ms(
            self.config.heartbeat_timeout_ms(),
            ack_heartbeat_interval_ms,
        ));
        let mut inactivity_deadline = Instant::now() + heartbeat_timeout;

        let outcome = loop {
            let inactivity_sleep = tokio::time::sleep_until(inactivity_deadline);
            tokio::pin!(inactivity_sleep);

            tokio::select! {
                biased;
                () = wait_shutdown(shutdown_rx) => {
                    break Ok(NodeExitReason::Shutdown);
                }
                () = wait_flag(&mut writer_closed_rx) => {
                    break Err(NodeClientError::Disconnected);
                }
                Some((finished_id, seq)) = done_rx.recv() => {
                    remove_stream_if_seq(&mut active_streams, &finished_id, seq);
                }
                () = &mut inactivity_sleep => {
                    break Err(NodeClientError::Disconnected);
                }
                msg = ws_reader.next() => {
                    let Some(msg_res) = msg else {
                        break Err(NodeClientError::Disconnected);
                    };
                    inactivity_deadline = Instant::now() + heartbeat_timeout;

                    match msg_res {
                        Ok(Message::Binary(bytes)) => {
                            let frame = match TunnelFrame::decode_bytes(bytes.as_slice()) {
                                Ok(f) => f,
                                Err(_) => break Err(NodeClientError::UnexpectedFrame),
                            };
                            match frame {
                                TunnelFrame::Heartbeat { seq, .. } => {
                                    let ack = TunnelFrame::HeartbeatAck { seq };
                                    if let Ok(encoded) = ack.encode_bytes() {
                                        if control_tx.try_send(ControlOutbound::Frame(encoded)).is_err() {
                                            break Err(NodeClientError::Disconnected);
                                        }
                                    } else {
                                        break Err(NodeClientError::UnexpectedFrame);
                                    }
                                }
                                TunnelFrame::StreamOpen {
                                    request_id,
                                    model_id,
                                    target_dialect,
                                    payload,
                                } => {
                                    drain_completed(&mut done_rx, &mut active_streams);

                                    let Some(spec) = self.config.find_model(&model_id) else {
                                        if !send_stream_error(
                                            &control_tx,
                                            request_id,
                                            404,
                                            "unknown local model",
                                        ) {
                                            break Err(NodeClientError::Disconnected);
                                        }
                                        continue;
                                    };

                                    if spec.backend.dialect() != target_dialect {
                                        if !send_stream_error(
                                            &control_tx,
                                            request_id,
                                            400,
                                            "target dialect mismatch",
                                        ) {
                                            break Err(NodeClientError::Disconnected);
                                        }
                                        continue;
                                    }

                                    if let Err(err) = verify_payload_model(&payload, &model_id) {
                                        let (status, message) = match err {
                                            TunnelFrameError::InvalidJson => {
                                                (400, "invalid stream request payload")
                                            }
                                            _ => (403, "payload model mismatch"),
                                        };
                                        if !send_stream_error(
                                            &control_tx,
                                            request_id,
                                            status,
                                            message,
                                        ) {
                                            break Err(NodeClientError::Disconnected);
                                        }
                                        continue;
                                    }

                                    let Some(backend) = self.config.backend_for(spec.backend).cloned() else {
                                        if !send_stream_error(
                                            &control_tx,
                                            request_id,
                                            503,
                                            "local backend unavailable",
                                        ) {
                                            break Err(NodeClientError::Disconnected);
                                        }
                                        continue;
                                    };

                                    if active_streams.contains_key(&request_id) {
                                        if !send_stream_error(
                                            &control_tx,
                                            request_id,
                                            409,
                                            "duplicate active request id",
                                        ) {
                                            break Err(NodeClientError::Disconnected);
                                        }
                                        continue;
                                    }

                                    if active_streams.len() >= self.config.max_concurrent_streams() {
                                        if !send_stream_error(
                                            &control_tx,
                                            request_id,
                                            503,
                                            "node stream capacity exceeded",
                                        ) {
                                            break Err(NodeClientError::Disconnected);
                                        }
                                        continue;
                                    }

                                    next_stream_seq = next_stream_seq.wrapping_add(1);
                                    let seq = next_stream_seq;
                                    let task_req_id = request_id.clone();
                                    let task_data_tx = data_tx.clone();
                                    let task_control_tx = control_tx.clone();
                                    let task_done_tx = done_tx.clone();
                                    let bridge_timeouts = self.config.bridge_timeouts();

                                    let handle = tokio::spawn(async move {
                                        let _done_guard = DoneGuard {
                                            request_id: task_req_id.clone(),
                                            seq,
                                            done_tx: task_done_tx,
                                        };

                                        let (chunk_tx, mut chunk_rx) =
                                            mpsc::channel::<Vec<u8>>(BRIDGE_CHUNK_CHANNEL_CAPACITY);
                                        let bridge_fut = stream_local_inference_with_timeouts(
                                            &backend,
                                            target_dialect,
                                            &payload,
                                            chunk_tx,
                                            bridge_timeouts,
                                        );
                                        let req_id_for_chunks = task_req_id.clone();
                                        let data_tx_for_chunks = task_data_tx.clone();
                                        let forward_fut = async move {
                                            while let Some(chunk) = chunk_rx.recv().await {
                                                if chunk.is_empty() {
                                                    continue;
                                                }
                                                let frame = TunnelFrame::StreamChunk {
                                                    request_id: req_id_for_chunks.clone(),
                                                    chunk,
                                                };
                                                let Ok(encoded) = frame.encode_bytes() else {
                                                    drop(chunk_rx);
                                                    return false;
                                                };
                                                if data_tx_for_chunks.send(encoded).await.is_err() {
                                                    drop(chunk_rx);
                                                    return false;
                                                }
                                            }
                                            true
                                        };

                                        let (bridge_res, forwarded_ok) =
                                            tokio::join!(bridge_fut, forward_fut);
                                        if !forwarded_ok {
                                            return;
                                        }

                                        match bridge_res {
                                            Ok(()) => {
                                                let end_frame = TunnelFrame::StreamEnd {
                                                    request_id: task_req_id,
                                                    usage: None,
                                                };
                                                if let Ok(encoded) = end_frame.encode_bytes() {
                                                    let _ = task_data_tx.send(encoded).await;
                                                }
                                            }
                                            Err(err) => {
                                                let err_frame = TunnelFrame::StreamError {
                                                    request_id: task_req_id,
                                                    status: err.http_status(),
                                                    message: err.redacted_message().to_owned(),
                                                };
                                                if let Ok(encoded) = err_frame.encode_bytes() {
                                                    let _ = task_control_tx
                                                        .send(ControlOutbound::Frame(encoded))
                                                        .await;
                                                }
                                            }
                                        }
                                    });

                                    active_streams.insert(request_id, (seq, handle));
                                }
                                TunnelFrame::StreamCancel { request_id } => {
                                    if let Some((_, handle)) = active_streams.remove(&request_id) {
                                        handle.abort();
                                    }
                                }
                                TunnelFrame::Revoke { reason } => {
                                    break Ok(NodeExitReason::Revoked { reason });
                                }
                                TunnelFrame::RegisterModels { .. }
                                | TunnelFrame::Ack { .. }
                                | TunnelFrame::HeartbeatAck { .. }
                                | TunnelFrame::StreamChunk { .. }
                                | TunnelFrame::StreamEnd { .. }
                                | TunnelFrame::StreamError { .. } => {
                                    break Err(NodeClientError::UnexpectedFrame);
                                }
                            }
                        }
                        Ok(Message::Ping(payload)) => {
                            if control_tx
                                .try_send(ControlOutbound::Pong(payload.as_slice().to_vec()))
                                .is_err()
                            {
                                break Err(NodeClientError::Disconnected);
                            }
                        }
                        Ok(Message::Pong(_)) => {}
                        Ok(Message::Close(_)) | Err(_) => {
                            break Err(NodeClientError::Disconnected);
                        }
                        Ok(Message::Text(_)) | Ok(Message::Frame(_)) => {
                            break Err(NodeClientError::UnexpectedFrame);
                        }
                    }
                }
            }
        };

        // Abort all active local bridge tasks immediately on exit (`I-08`).
        for (_, (_, handle)) in active_streams.drain() {
            handle.abort();
        }
        let _ = writer_stop_tx.send(true);
        if tokio::time::timeout(Duration::from_millis(CLOSE_FLUSH_TIMEOUT_MS), writer_handle)
            .await
            .is_err()
        {
            writer_abort.abort();
        }

        (outcome, Some(registered_at.elapsed()))
    }
}

async fn flush_bounded_close<W>(ws_sink: &mut W)
where
    W: futures_util::Sink<Message> + Unpin,
{
    let _ = tokio::time::timeout(Duration::from_millis(CLOSE_FLUSH_TIMEOUT_MS), async {
        let _ = ws_sink.send(Message::Close(None)).await;
        let _ = ws_sink.flush().await;
    })
    .await;
}

async fn send_or_stop<W>(
    ws_sink: &mut W,
    writer_stop_rx: &mut watch::Receiver<bool>,
    msg: Message,
) -> bool
where
    W: futures_util::Sink<Message> + Unpin,
{
    tokio::select! {
        biased;
        () = wait_flag(writer_stop_rx) => {
            flush_bounded_close(ws_sink).await;
            false
        }
        res = ws_sink.send(msg) => res.is_ok(),
    }
}

const fn effective_inactivity_timeout_ms(
    configured_timeout_ms: u64,
    ack_heartbeat_interval_ms: u64,
) -> u64 {
    let min_from_ack = ack_heartbeat_interval_ms.saturating_mul(3);
    if configured_timeout_ms >= min_from_ack {
        configured_timeout_ms
    } else {
        min_from_ack
    }
}

async fn send_bounded_close<S>(ws_stream: &mut tokio_tungstenite::WebSocketStream<S>)
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    let _ = tokio::time::timeout(
        Duration::from_millis(CLOSE_FLUSH_TIMEOUT_MS),
        ws_stream.send(Message::Close(None)),
    )
    .await;
}

fn send_stream_error(
    control_tx: &mpsc::Sender<ControlOutbound>,
    request_id: String,
    status: u16,
    message: &str,
) -> bool {
    let frame = TunnelFrame::StreamError {
        request_id,
        status,
        message: message.to_owned(),
    };
    let Ok(encoded) = frame.encode_bytes() else {
        return false;
    };
    control_tx.try_send(ControlOutbound::Frame(encoded)).is_ok()
}

fn remove_stream_if_seq(
    active_streams: &mut HashMap<String, (u64, JoinHandle<()>)>,
    request_id: &str,
    seq: u64,
) {
    if active_streams
        .get(request_id)
        .is_some_and(|(stored_seq, _)| *stored_seq == seq)
    {
        active_streams.remove(request_id);
    }
}

fn drain_completed(
    done_rx: &mut mpsc::UnboundedReceiver<(String, u64)>,
    active_streams: &mut HashMap<String, (u64, JoinHandle<()>)>,
) {
    while let Ok((id, seq)) = done_rx.try_recv() {
        remove_stream_if_seq(active_streams, &id, seq);
    }
}

async fn wait_shutdown(shutdown_rx: &mut watch::Receiver<bool>) {
    wait_flag(shutdown_rx).await;
}

async fn wait_flag(rx: &mut watch::Receiver<bool>) {
    loop {
        if *rx.borrow_and_update() {
            return;
        }
        if rx.changed().await.is_err() {
            return;
        }
    }
}

#[cfg(test)]
mod tests {
    use kairem_ir::tunnel::{LocalBackendKind, LocalModelSpec};
    use rcgen::{CertificateParams, KeyPair};
    use zeroize::Zeroizing;

    use crate::config::{GatewayEndpointConfig, LocalBackendConfig, NodeConfig, PrivateKeyKind};

    use super::{
        NodeClientError, NodeTunnelClient, build_mtls_client_config,
        effective_inactivity_timeout_ms,
    };

    fn test_config_with_valid_pki() -> NodeConfig {
        let key = KeyPair::generate().expect("key");
        let params = CertificateParams::new(vec![String::from("node.local")]).expect("params");
        let cert = params.self_signed(&key).expect("cert");
        let cert_der = rustls_pki_types::CertificateDer::from(cert.der().to_vec());
        let key_der = Zeroizing::new(key.serialize_der());

        NodeConfig::new(
            GatewayEndpointConfig::parse("wss://127.0.0.1:8443/tunnel", Some("localhost".into()))
                .expect("gateway"),
            Zeroizing::new(String::from("secret-token-for-client-test")),
            vec![cert_der.clone()],
            PrivateKeyKind::Pkcs8,
            key_der,
            vec![cert_der],
            vec![
                LocalBackendConfig::parse(LocalBackendKind::Ollama, "http://127.0.0.1:11434")
                    .expect("backend"),
            ],
            vec![LocalModelSpec {
                model_id: String::from("llama3.1:8b"),
                backend: LocalBackendKind::Ollama,
                max_context_tokens: 8192,
                supports_tools: true,
                supports_vision: false,
                supports_structured_json: true,
            }],
        )
        .expect("node config")
    }

    #[test]
    fn builds_mtls_client_config_and_redacts_debug() {
        let cfg = test_config_with_valid_pki();
        assert!(build_mtls_client_config(&cfg).is_ok());

        let client = NodeTunnelClient::new(cfg).expect("client");
        let debug = format!("{client:?}");
        assert!(debug.contains("[REDACTED]"));
        assert!(!debug.contains("secret-token-for-client-test"));
    }

    #[test]
    fn rejects_corrupt_der_material_on_tls_build() {
        let valid = test_config_with_valid_pki();
        let bad_cfg = NodeConfig::new(
            valid.gateway().clone(),
            Zeroizing::new(String::from("valid-token")),
            valid.client_cert_chain().to_vec(),
            PrivateKeyKind::Pkcs8,
            Zeroizing::new(vec![0xDE, 0xAD, 0xBE, 0xEF]),
            valid.gateway_ca_roots().to_vec(),
            valid.backends().to_vec(),
            valid.models().to_vec(),
        )
        .expect("config struct validation");

        assert_eq!(
            NodeTunnelClient::new(bad_cfg).unwrap_err(),
            NodeClientError::InvalidTlsConfig
        );
    }

    #[test]
    fn effective_inactivity_timeout_respects_three_times_ack_heartbeat_interval() {
        assert_eq!(effective_inactivity_timeout_ms(120, 40), 120);
        assert_eq!(effective_inactivity_timeout_ms(50, 100), 300);
        assert_eq!(effective_inactivity_timeout_ms(45_000, 15_000), 45_000);
        assert_eq!(effective_inactivity_timeout_ms(45_000, 20_000), 60_000);
        assert_eq!(effective_inactivity_timeout_ms(10_000, u64::MAX), u64::MAX);
    }
}
