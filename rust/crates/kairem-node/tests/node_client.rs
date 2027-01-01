//! Offline real-mTLS loopback integration tests for `kairem_node::tunnel_client` (`I-01`, `I-02`, `I-08`, `I-11`).

#![forbid(unsafe_code)]

use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use futures_util::{SinkExt, StreamExt};
use http::header::{AUTHORIZATION, CONTENT_TYPE};
use http::{Response, StatusCode};
use kairem_ir::Dialect;
use kairem_ir::tunnel::{LocalBackendKind, LocalModelSpec, MAX_TUNNEL_FRAME_BYTES, TunnelFrame};
use kairem_node::config::{
    GatewayEndpointConfig, LocalBackendConfig, LocalBridgeTimeouts, NodeConfig,
    parse_cert_chain_pem, parse_private_key_pem,
};
use kairem_node::tunnel_client::{NodeExitReason, NodeTunnelClient};
use rcgen::{
    BasicConstraints, Certificate, CertificateParams, ExtendedKeyUsagePurpose, IsCa, KeyPair,
    KeyUsagePurpose,
};
use rustls::server::WebPkiClientVerifier;
use rustls::{RootCertStore, ServerConfig};
use rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::{oneshot, watch};
use tokio_rustls::TlsAcceptor;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::handshake::server::{
    ErrorResponse as WsErrorResponse, Request as WsRequest, Response as WsResponse,
};
use tokio_tungstenite::tungstenite::protocol::WebSocketConfig;
use zeroize::Zeroizing;

fn der_to_pem(label: &str, der: &[u8]) -> Vec<u8> {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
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
    out.into_bytes()
}

struct TestPki {
    ca_pem: Vec<u8>,
    ca_der: CertificateDer<'static>,
    server_der: CertificateDer<'static>,
    server_key: PrivateKeyDer<'static>,
    client_cert_pem: Vec<u8>,
    client_key_pem: Vec<u8>,
}

impl TestPki {
    fn generate() -> Self {
        let mut ca_params = CertificateParams::new(Vec::<String>::new()).expect("ca params");
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        let ca_key = KeyPair::generate().expect("ca key");
        let ca_cert: Certificate = ca_params.self_signed(&ca_key).expect("self-sign ca");

        let mut server_params =
            CertificateParams::new(vec![String::from("localhost")]).expect("server params");
        server_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        let server_key_pair = KeyPair::generate().expect("server key");
        let server_cert = server_params
            .signed_by(&server_key_pair, &ca_cert, &ca_key)
            .expect("sign server cert");

        let mut client_params =
            CertificateParams::new(vec![String::from("node-01.local")]).expect("client params");
        client_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
        let client_key_pair = KeyPair::generate().expect("client key");
        let client_cert = client_params
            .signed_by(&client_key_pair, &ca_cert, &ca_key)
            .expect("sign client cert");

        Self {
            ca_pem: der_to_pem("CERTIFICATE", ca_cert.der().as_ref()),
            ca_der: CertificateDer::from(ca_cert.der().to_vec()),
            server_der: CertificateDer::from(server_cert.der().to_vec()),
            server_key: PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
                server_key_pair.serialize_der(),
            )),
            client_cert_pem: der_to_pem("CERTIFICATE", client_cert.der().as_ref()),
            client_key_pem: der_to_pem("PRIVATE KEY", &client_key_pair.serialize_der()),
        }
    }

    fn mtls_acceptor(&self) -> TlsAcceptor {
        #[allow(deprecated)]
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let mut roots = RootCertStore::empty();
        roots.add(self.ca_der.clone()).expect("add ca root");
        let verifier =
            WebPkiClientVerifier::builder_with_provider(Arc::new(roots), Arc::clone(&provider))
                .build()
                .expect("client verifier");
        let cfg = ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .expect("protocol versions")
            .with_client_cert_verifier(verifier)
            .with_single_cert(vec![self.server_der.clone()], self.server_key.clone_key())
            .expect("server config");
        TlsAcceptor::from(Arc::new(cfg))
    }

    fn node_config(
        &self,
        gateway_addr: SocketAddr,
        token: &str,
        backends: Vec<LocalBackendConfig>,
        models: Vec<LocalModelSpec>,
    ) -> NodeConfig {
        let client_certs = parse_cert_chain_pem(&self.client_cert_pem).expect("client cert pem");
        let (key_kind, key_der) =
            parse_private_key_pem(&self.client_key_pem).expect("client key pem");
        let ca_roots = parse_cert_chain_pem(&self.ca_pem).expect("ca pem");

        let gateway = GatewayEndpointConfig::parse(
            &format!("wss://127.0.0.1:{}/v1/node/tunnel", gateway_addr.port()),
            Some(String::from("localhost")),
        )
        .expect("gateway config");

        NodeConfig::new(
            gateway,
            Zeroizing::new(token.to_owned()),
            client_certs,
            key_kind,
            key_der,
            ca_roots,
            backends,
            models,
        )
        .expect("node config")
    }
}

fn model_spec(id: &str, backend: LocalBackendKind) -> LocalModelSpec {
    LocalModelSpec {
        model_id: id.to_owned(),
        backend,
        max_context_tokens: 8192,
        supports_tools: true,
        supports_vision: false,
        supports_structured_json: true,
    }
}

fn ws_config() -> WebSocketConfig {
    let mut cfg = WebSocketConfig::default();
    cfg.max_message_size = Some(MAX_TUNNEL_FRAME_BYTES);
    cfg.max_frame_size = Some(MAX_TUNNEL_FRAME_BYTES);
    cfg
}

async fn read_tunnel_frame<S>(ws: &mut tokio_tungstenite::WebSocketStream<S>) -> TunnelFrame
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    loop {
        let msg = ws
            .next()
            .await
            .expect("ws stream open")
            .expect("ws frame ok");
        match msg {
            Message::Binary(bytes) => {
                return TunnelFrame::decode_bytes(bytes.as_slice()).expect("decode tunnel frame");
            }
            Message::Ping(p) => {
                ws.send(Message::Pong(p)).await.expect("pong");
            }
            Message::Pong(_) => {}
            other => panic!("unexpected ws message: {other:?}"),
        }
    }
}

async fn send_tunnel_frame<S>(ws: &mut tokio_tungstenite::WebSocketStream<S>, frame: &TunnelFrame)
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    let encoded = frame.encode_bytes().expect("encode tunnel frame");
    ws.send(Message::Binary(encoded.into()))
        .await
        .expect("send tunnel frame");
}

async fn accept_authenticated_ws(
    acceptor: &TlsAcceptor,
    listener: &TcpListener,
    expected_token: &str,
) -> tokio_tungstenite::WebSocketStream<tokio_rustls::server::TlsStream<tokio::net::TcpStream>> {
    let (tcp, _) = listener.accept().await.expect("accept tcp");
    let tls = acceptor.accept(tcp).await.expect("mtls accept");
    assert!(
        tls.get_ref()
            .1
            .peer_certificates()
            .is_some_and(|c| !c.is_empty()),
        "client certificate must be presented during mTLS"
    );

    let expected_header = format!("Bearer {expected_token}");
    tokio_tungstenite::accept_hdr_async_with_config(
        tls,
        move |req: &WsRequest, resp: WsResponse| -> Result<WsResponse, WsErrorResponse> {
            let auth = req
                .headers()
                .get(AUTHORIZATION)
                .and_then(|v| v.to_str().ok());
            if auth == Some(expected_header.as_str()) {
                Ok(resp)
            } else {
                Err(Response::builder()
                    .status(StatusCode::UNAUTHORIZED)
                    .header(CONTENT_TYPE, "text/plain; charset=utf-8")
                    .body(Some(String::from("unauthorized")))
                    .expect("401"))
            }
        },
        Some(ws_config()),
    )
    .await
    .expect("ws accept")
}

async fn spawn_mock_ollama_server() -> (SocketAddr, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind ollama");
    let addr = listener.local_addr().expect("ollama addr");
    let handle = tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut req = vec![0u8; 2048];
                let _ = sock.read(&mut req).await;
                let head = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Type: application/x-ndjson\r\n\r\n";
                let _ = sock.write_all(head.as_bytes()).await;
                let c1 = "{\"message\":{\"content\":\"ollama-\"}}\n";
                let c2 = "{\"message\":{\"content\":\"ok\"},\"done\":true}\n";
                for c in [c1, c2] {
                    let wire = format!("{:x}\r\n{}\r\n", c.len(), c);
                    let _ = sock.write_all(wire.as_bytes()).await;
                }
                let _ = sock.write_all(b"0\r\n\r\n").await;
                let _ = sock.flush().await;
            });
        }
    });
    (addr, handle)
}

async fn spawn_mock_openai_server() -> (SocketAddr, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind openai");
    let addr = listener.local_addr().expect("openai addr");
    let handle = tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut req = vec![0u8; 2048];
                let _ = sock.read(&mut req).await;
                let body = "data: {\"choices\":[{\"delta\":{\"content\":\"vllm-ok\"}}]}\n\ndata: [DONE]\n\n";
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Length: {}\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = sock.write_all(resp.as_bytes()).await;
                let _ = sock.flush().await;
            });
        }
    });
    (addr, handle)
}

#[tokio::test]
async fn mtls_handshake_register_heartbeat_and_dual_dialect_streaming_plus_validation() {
    let pki = TestPki::generate();
    let acceptor = pki.mtls_acceptor();
    let gw_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind gw");
    let gw_addr = gw_listener.local_addr().expect("gw addr");

    let (ollama_addr, ollama_srv) = spawn_mock_ollama_server().await;
    let (openai_addr, openai_srv) = spawn_mock_openai_server().await;

    let token = "node-token-mtls-e2e-1";
    let cfg = pki
        .node_config(
            gw_addr,
            token,
            vec![
                LocalBackendConfig::parse(
                    LocalBackendKind::Ollama,
                    &format!("http://127.0.0.1:{}", ollama_addr.port()),
                )
                .expect("ollama cfg"),
                LocalBackendConfig::parse(
                    LocalBackendKind::OpenAiCompatible,
                    &format!("http://127.0.0.1:{}", openai_addr.port()),
                )
                .expect("openai cfg"),
            ],
            vec![
                model_spec("llama3.1:8b", LocalBackendKind::Ollama),
                model_spec("qwen2.5-coder", LocalBackendKind::OpenAiCompatible),
            ],
        )
        .with_max_concurrent_streams(2)
        .expect("max streams");

    let client = NodeTunnelClient::new(cfg).expect("client");
    let (shutdown_tx, mut shutdown_rx) = watch::channel(false);

    let gw_task = tokio::spawn(async move {
        let mut ws = accept_authenticated_ws(&acceptor, &gw_listener, token).await;

        // 1. Expect RegisterModels -> reply Ack.
        match read_tunnel_frame(&mut ws).await {
            TunnelFrame::RegisterModels { models } => {
                assert_eq!(models.len(), 2);
            }
            other => panic!("expected RegisterModels, got {other:?}"),
        }
        send_tunnel_frame(
            &mut ws,
            &TunnelFrame::Ack {
                session_id: String::from("sess-1"),
                heartbeat_interval_ms: 15_000,
                accepted_models: 2,
            },
        )
        .await;

        // 2. Heartbeat -> HeartbeatAck.
        send_tunnel_frame(
            &mut ws,
            &TunnelFrame::Heartbeat {
                seq: 42,
                timestamp_ms: 1_750_000_000_000,
            },
        )
        .await;
        assert_eq!(
            read_tunnel_frame(&mut ws).await,
            TunnelFrame::HeartbeatAck { seq: 42 }
        );

        // 3. Stream Ollama NDJSON.
        send_tunnel_frame(
            &mut ws,
            &TunnelFrame::StreamOpen {
                request_id: String::from("req-ollama"),
                model_id: String::from("llama3.1:8b"),
                target_dialect: Dialect::Ollama,
                payload: br#"{"model":"llama3.1:8b","stream":true}"#.to_vec(),
            },
        )
        .await;
        let mut ollama_bytes = Vec::new();
        loop {
            match read_tunnel_frame(&mut ws).await {
                TunnelFrame::StreamChunk { request_id, chunk } => {
                    assert_eq!(request_id, "req-ollama");
                    ollama_bytes.extend_from_slice(&chunk);
                }
                TunnelFrame::StreamEnd { request_id, usage } => {
                    assert_eq!(request_id, "req-ollama");
                    assert_eq!(usage, None);
                    break;
                }
                other => panic!("unexpected frame during ollama stream: {other:?}"),
            }
        }
        assert_eq!(
            ollama_bytes,
            b"{\"message\":{\"content\":\"ollama-\"}}\n{\"message\":{\"content\":\"ok\"},\"done\":true}\n"
        );

        // 4. Stream OpenAI SSE.
        send_tunnel_frame(
            &mut ws,
            &TunnelFrame::StreamOpen {
                request_id: String::from("req-openai"),
                model_id: String::from("qwen2.5-coder"),
                target_dialect: Dialect::OpenAi,
                payload: br#"{"model":"qwen2.5-coder","stream":true}"#.to_vec(),
            },
        )
        .await;
        let mut openai_bytes = Vec::new();
        loop {
            match read_tunnel_frame(&mut ws).await {
                TunnelFrame::StreamChunk { request_id, chunk } => {
                    assert_eq!(request_id, "req-openai");
                    openai_bytes.extend_from_slice(&chunk);
                }
                TunnelFrame::StreamEnd { request_id, .. } => {
                    assert_eq!(request_id, "req-openai");
                    break;
                }
                other => panic!("unexpected frame during openai stream: {other:?}"),
            }
        }
        assert_eq!(
            openai_bytes,
            b"data: {\"choices\":[{\"delta\":{\"content\":\"vllm-ok\"}}]}\n\ndata: [DONE]\n\n"
        );

        // 5. Unknown model -> 404 StreamError without touching backend.
        send_tunnel_frame(
            &mut ws,
            &TunnelFrame::StreamOpen {
                request_id: String::from("req-404"),
                model_id: String::from("nonexistent"),
                target_dialect: Dialect::Ollama,
                payload: b"{}".to_vec(),
            },
        )
        .await;
        match read_tunnel_frame(&mut ws).await {
            TunnelFrame::StreamError {
                request_id, status, ..
            } => {
                assert_eq!(request_id, "req-404");
                assert_eq!(status, 404);
            }
            other => panic!("expected 404 StreamError, got {other:?}"),
        }

        // 6. Mismatched dialect -> 400 StreamError without touching backend.
        send_tunnel_frame(
            &mut ws,
            &TunnelFrame::StreamOpen {
                request_id: String::from("req-400"),
                model_id: String::from("llama3.1:8b"),
                target_dialect: Dialect::OpenAi,
                payload: b"{}".to_vec(),
            },
        )
        .await;
        match read_tunnel_frame(&mut ws).await {
            TunnelFrame::StreamError {
                request_id, status, ..
            } => {
                assert_eq!(request_id, "req-400");
                assert_eq!(status, 400);
            }
            other => panic!("expected 400 StreamError, got {other:?}"),
        }

        let _ = shutdown_tx.send(true);
    });

    let exit = client
        .run_once(&mut shutdown_rx)
        .await
        .expect("run_once ok");
    assert_eq!(exit, NodeExitReason::Shutdown);
    gw_task.await.expect("gw join");
    ollama_srv.abort();
    openai_srv.abort();
}

#[tokio::test]
async fn stream_cancel_aborts_infinite_local_gpu_stream_within_50ms_and_enforces_409_503() {
    let pki = TestPki::generate();
    let acceptor = pki.mtls_acceptor();
    let gw_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind gw");
    let gw_addr = gw_listener.local_addr().expect("gw addr");

    // Infinite local GPU stream server reporting exact socket close timestamp.
    let gpu_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind gpu");
    let gpu_addr = gpu_listener.local_addr().expect("gpu addr");
    let (closed_tx, closed_rx) = oneshot::channel::<Instant>();
    let gpu_task = tokio::spawn(async move {
        let (mut sock, _) = gpu_listener.accept().await.expect("accept gpu");
        let mut req = vec![0u8; 1024];
        let _ = sock.read(&mut req).await;
        let head = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\ntok1\n\r\n";
        sock.write_all(head.as_bytes()).await.expect("write first");
        sock.flush().await.expect("flush first");

        let mut buf = [0u8; 32];
        loop {
            tokio::select! {
                res = sock.read(&mut buf) => {
                    match res {
                        Ok(0) | Err(_) => {
                            let _ = closed_tx.send(Instant::now());
                            break;
                        }
                        Ok(_) => {}
                    }
                }
                () = tokio::time::sleep(Duration::from_millis(5)) => {
                    if sock.write_all(b"5\r\ntok+\n\r\n").await.is_err() {
                        let _ = closed_tx.send(Instant::now());
                        break;
                    }
                }
            }
        }
    });

    let token = "node-token-cancel-1";
    let cfg = pki
        .node_config(
            gw_addr,
            token,
            vec![
                LocalBackendConfig::parse(
                    LocalBackendKind::Ollama,
                    &format!("http://127.0.0.1:{}", gpu_addr.port()),
                )
                .expect("gpu cfg"),
            ],
            vec![model_spec("llama3.1:70b", LocalBackendKind::Ollama)],
        )
        .with_max_concurrent_streams(1)
        .expect("max 1 stream");

    let client = NodeTunnelClient::new(cfg).expect("client");
    let (shutdown_tx, mut shutdown_rx) = watch::channel(false);

    let gw_task = tokio::spawn(async move {
        let mut ws = accept_authenticated_ws(&acceptor, &gw_listener, token).await;
        let _ = read_tunnel_frame(&mut ws).await; // RegisterModels
        send_tunnel_frame(
            &mut ws,
            &TunnelFrame::Ack {
                session_id: String::from("sess-cancel"),
                heartbeat_interval_ms: 15_000,
                accepted_models: 1,
            },
        )
        .await;

        // Open infinite stream.
        send_tunnel_frame(
            &mut ws,
            &TunnelFrame::StreamOpen {
                request_id: String::from("req-inf"),
                model_id: String::from("llama3.1:70b"),
                target_dialect: Dialect::Ollama,
                payload: br#"{"model":"llama3.1:70b","stream":true}"#.to_vec(),
            },
        )
        .await;

        // Wait for first chunk to confirm local GPU stream is live.
        loop {
            if let TunnelFrame::StreamChunk { request_id, .. } = read_tunnel_frame(&mut ws).await {
                assert_eq!(request_id, "req-inf");
                break;
            }
        }

        // Duplicate request_id -> 409.
        send_tunnel_frame(
            &mut ws,
            &TunnelFrame::StreamOpen {
                request_id: String::from("req-inf"),
                model_id: String::from("llama3.1:70b"),
                target_dialect: Dialect::Ollama,
                payload: br#"{"model":"llama3.1:70b","stream":true}"#.to_vec(),
            },
        )
        .await;
        loop {
            if let TunnelFrame::StreamError {
                request_id, status, ..
            } = read_tunnel_frame(&mut ws).await
            {
                assert_eq!(request_id, "req-inf");
                assert_eq!(status, 409);
                break;
            }
        }

        // Capacity exceeded (max_concurrent_streams == 1) -> 503.
        send_tunnel_frame(
            &mut ws,
            &TunnelFrame::StreamOpen {
                request_id: String::from("req-cap"),
                model_id: String::from("llama3.1:70b"),
                target_dialect: Dialect::Ollama,
                payload: br#"{"model":"llama3.1:70b","stream":true}"#.to_vec(),
            },
        )
        .await;
        loop {
            if let TunnelFrame::StreamError {
                request_id, status, ..
            } = read_tunnel_frame(&mut ws).await
            {
                assert_eq!(request_id, "req-cap");
                assert_eq!(status, 503);
                break;
            }
        }

        // Send StreamCancel and verify loopback GPU socket closes in < 50ms.
        let cancel_sent = Instant::now();
        send_tunnel_frame(
            &mut ws,
            &TunnelFrame::StreamCancel {
                request_id: String::from("req-inf"),
            },
        )
        .await;

        let closed_at = tokio::time::timeout(Duration::from_millis(50), closed_rx)
            .await
            .expect("GPU stream must abort within 50ms of StreamCancel")
            .expect("closed_rx");
        assert!(
            closed_at.saturating_duration_since(cancel_sent) < Duration::from_millis(50),
            "StreamCancel propagation exceeded 50ms SLA"
        );

        let _ = shutdown_tx.send(true);
    });

    let exit = client.run_once(&mut shutdown_rx).await.expect("run_once");
    assert_eq!(exit, NodeExitReason::Shutdown);
    gw_task.await.expect("gw join");
    gpu_task.await.expect("gpu join");
}

#[tokio::test]
async fn revoke_aborts_active_stream_and_stops_reconnect_with_zero_retries() {
    let pki = TestPki::generate();
    let acceptor = pki.mtls_acceptor();
    let gw_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind gw");
    let gw_addr = gw_listener.local_addr().expect("gw addr");
    let connections = Arc::new(AtomicUsize::new(0));
    let connections_srv = Arc::clone(&connections);

    let gpu_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind gpu");
    let gpu_addr = gpu_listener.local_addr().expect("gpu addr");
    let (closed_tx, closed_rx) = oneshot::channel::<()>();
    let gpu_task = tokio::spawn(async move {
        let (mut sock, _) = gpu_listener.accept().await.expect("accept gpu");
        let mut req = vec![0u8; 512];
        let _ = sock.read(&mut req).await;
        let _ = sock
            .write_all(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n4\r\nlive\r\n")
            .await;
        let mut buf = [0u8; 32];
        loop {
            tokio::select! {
                res = sock.read(&mut buf) => {
                    if matches!(res, Ok(0) | Err(_)) {
                        let _ = closed_tx.send(());
                        break;
                    }
                }
                () = tokio::time::sleep(Duration::from_millis(5)) => {
                    if sock.write_all(b"1\r\n.\r\n").await.is_err() {
                        let _ = closed_tx.send(());
                        break;
                    }
                }
            }
        }
    });

    let token = "node-token-revoke-1";
    let cfg = pki
        .node_config(
            gw_addr,
            token,
            vec![
                LocalBackendConfig::parse(
                    LocalBackendKind::Ollama,
                    &format!("http://127.0.0.1:{}", gpu_addr.port()),
                )
                .expect("gpu cfg"),
            ],
            vec![model_spec("llama3.1:8b", LocalBackendKind::Ollama)],
        )
        .with_reconnect_bounds(20, 100)
        .expect("bounds");

    let client = NodeTunnelClient::new(cfg).expect("client");
    let (_shutdown_tx, shutdown_rx) = watch::channel(false);

    let gw_task = tokio::spawn(async move {
        connections_srv.fetch_add(1, Ordering::SeqCst);
        let mut ws = accept_authenticated_ws(&acceptor, &gw_listener, token).await;
        let _ = read_tunnel_frame(&mut ws).await; // RegisterModels
        send_tunnel_frame(
            &mut ws,
            &TunnelFrame::Ack {
                session_id: String::from("sess-rev"),
                heartbeat_interval_ms: 15_000,
                accepted_models: 1,
            },
        )
        .await;

        send_tunnel_frame(
            &mut ws,
            &TunnelFrame::StreamOpen {
                request_id: String::from("req-live"),
                model_id: String::from("llama3.1:8b"),
                target_dialect: Dialect::Ollama,
                payload: br#"{"model":"llama3.1:8b","stream":true}"#.to_vec(),
            },
        )
        .await;
        let _ = read_tunnel_frame(&mut ws).await; // first chunk

        send_tunnel_frame(
            &mut ws,
            &TunnelFrame::Revoke {
                reason: String::from("operator revoked node"),
            },
        )
        .await;
    });

    let exit = client
        .run_with_reconnect(shutdown_rx)
        .await
        .expect("run_with_reconnect");
    assert_eq!(
        exit,
        NodeExitReason::Revoked {
            reason: String::from("operator revoked node")
        }
    );
    assert_eq!(
        connections.load(Ordering::SeqCst),
        1,
        "Revoke must never retry"
    );

    tokio::time::timeout(Duration::from_millis(100), closed_rx)
        .await
        .expect("Revoke must abort active local GPU stream")
        .expect("closed");
    gw_task.await.expect("gw join");
    gpu_task.await.expect("gpu join");
}

#[tokio::test]
async fn auth_rejection_401_stops_reconnect_immediately_with_zero_retries() {
    let pki = TestPki::generate();
    let acceptor = pki.mtls_acceptor();
    let gw_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind gw");
    let gw_addr = gw_listener.local_addr().expect("gw addr");
    let attempts = Arc::new(AtomicUsize::new(0));
    let attempts_srv = Arc::clone(&attempts);

    let cfg = pki
        .node_config(
            gw_addr,
            "wrong-token",
            vec![
                LocalBackendConfig::parse(LocalBackendKind::Ollama, "http://127.0.0.1:11434")
                    .expect("ollama"),
            ],
            vec![model_spec("llama3.1:8b", LocalBackendKind::Ollama)],
        )
        .with_reconnect_bounds(20, 100)
        .expect("bounds");

    let client = NodeTunnelClient::new(cfg).expect("client");
    let (_shutdown_tx, shutdown_rx) = watch::channel(false);

    let gw_task = tokio::spawn(async move {
        attempts_srv.fetch_add(1, Ordering::SeqCst);
        let (tcp, _) = gw_listener.accept().await.expect("accept");
        let tls = acceptor.accept(tcp).await.expect("tls");
        let res = tokio_tungstenite::accept_hdr_async_with_config(
            tls,
            |_req: &WsRequest, _resp: WsResponse| -> Result<WsResponse, WsErrorResponse> {
                Err(Response::builder()
                    .status(StatusCode::UNAUTHORIZED)
                    .header(CONTENT_TYPE, "text/plain; charset=utf-8")
                    .body(Some(String::from("unauthorized")))
                    .expect("401"))
            },
            Some(ws_config()),
        )
        .await;
        assert!(res.is_err());
    });

    let exit = client
        .run_with_reconnect(shutdown_rx)
        .await
        .expect("run_with_reconnect");
    assert_eq!(exit, NodeExitReason::AuthRejected);
    assert_eq!(
        attempts.load(Ordering::SeqCst),
        1,
        "401 AuthRejected must never retry"
    );
    gw_task.await.expect("gw join");
}

#[tokio::test]
async fn transient_disconnect_reconnects_within_1s_and_resumes_serving() {
    let pki = TestPki::generate();
    let acceptor = pki.mtls_acceptor();
    let gw_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind gw");
    let gw_addr = gw_listener.local_addr().expect("gw addr");
    let (ollama_addr, ollama_srv) = spawn_mock_ollama_server().await;

    let token = "node-token-reconnect-1";
    let cfg = pki
        .node_config(
            gw_addr,
            token,
            vec![
                LocalBackendConfig::parse(
                    LocalBackendKind::Ollama,
                    &format!("http://127.0.0.1:{}", ollama_addr.port()),
                )
                .expect("ollama"),
            ],
            vec![model_spec("llama3.1:8b", LocalBackendKind::Ollama)],
        )
        .with_reconnect_bounds(25, 200)
        .expect("bounds");

    let client = NodeTunnelClient::new(cfg).expect("client");
    let (shutdown_tx, shutdown_rx) = watch::channel(false);

    let gw_task = tokio::spawn(async move {
        // Session 1: accept, register, then abruptly drop connection.
        {
            let mut ws = accept_authenticated_ws(&acceptor, &gw_listener, token).await;
            let _ = read_tunnel_frame(&mut ws).await; // RegisterModels
            send_tunnel_frame(
                &mut ws,
                &TunnelFrame::Ack {
                    session_id: String::from("sess-drop-1"),
                    heartbeat_interval_ms: 15_000,
                    accepted_models: 1,
                },
            )
            .await;
            drop(ws);
        }

        // Session 2: must reconnect within < 1s and serve a full stream.
        let drop_at = Instant::now();
        let mut ws2 = tokio::time::timeout(
            Duration::from_secs(1),
            accept_authenticated_ws(&acceptor, &gw_listener, token),
        )
        .await
        .expect("node must reconnect within 1s");
        assert!(drop_at.elapsed() < Duration::from_secs(1));

        let _ = read_tunnel_frame(&mut ws2).await; // RegisterModels
        send_tunnel_frame(
            &mut ws2,
            &TunnelFrame::Ack {
                session_id: String::from("sess-recovered-2"),
                heartbeat_interval_ms: 15_000,
                accepted_models: 1,
            },
        )
        .await;

        send_tunnel_frame(
            &mut ws2,
            &TunnelFrame::StreamOpen {
                request_id: String::from("req-after-reconnect"),
                model_id: String::from("llama3.1:8b"),
                target_dialect: Dialect::Ollama,
                payload: br#"{"model":"llama3.1:8b","stream":true}"#.to_vec(),
            },
        )
        .await;

        let mut received = Vec::new();
        loop {
            match read_tunnel_frame(&mut ws2).await {
                TunnelFrame::StreamChunk { chunk, .. } => received.extend_from_slice(&chunk),
                TunnelFrame::StreamEnd { request_id, .. } => {
                    assert_eq!(request_id, "req-after-reconnect");
                    break;
                }
                other => panic!("unexpected frame after reconnect: {other:?}"),
            }
        }
        assert!(received.starts_with(b"{\"message\":{\"content\":\"ollama-\"}}"));
        let _ = shutdown_tx.send(true);
    });

    let exit = client
        .run_with_reconnect(shutdown_rx)
        .await
        .expect("run_with_reconnect");
    assert_eq!(exit, NodeExitReason::Shutdown);
    gw_task.await.expect("gw join");
    ollama_srv.abort();
}

#[tokio::test]
async fn short_heartbeat_timeout_stays_alive_with_periodic_gateway_heartbeats() {
    let pki = TestPki::generate();
    let acceptor = pki.mtls_acceptor();
    let gw_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind gw");
    let gw_addr = gw_listener.local_addr().expect("gw addr");

    let token = "node-token-short-hb-1";
    let cfg = pki
        .node_config(
            gw_addr,
            token,
            vec![
                LocalBackendConfig::parse(LocalBackendKind::Ollama, "http://127.0.0.1:11434")
                    .expect("ollama"),
            ],
            vec![model_spec("llama3.1:8b", LocalBackendKind::Ollama)],
        )
        .with_heartbeat_timeout_ms(120)
        .expect("heartbeat timeout");

    let client = NodeTunnelClient::new(cfg).expect("client");
    let (shutdown_tx, mut shutdown_rx) = watch::channel(false);

    let gw_task = tokio::spawn(async move {
        let mut ws = accept_authenticated_ws(&acceptor, &gw_listener, token).await;
        assert!(matches!(
            read_tunnel_frame(&mut ws).await,
            TunnelFrame::RegisterModels { .. }
        ));
        send_tunnel_frame(
            &mut ws,
            &TunnelFrame::Ack {
                session_id: String::from("sess-hb-live"),
                heartbeat_interval_ms: 40,
                accepted_models: 1,
            },
        )
        .await;

        let started = Instant::now();
        for seq in 1u64..=7 {
            tokio::time::sleep(Duration::from_millis(40)).await;
            send_tunnel_frame(
                &mut ws,
                &TunnelFrame::Heartbeat {
                    seq,
                    timestamp_ms: 1_750_000_000_000 + seq * 40,
                },
            )
            .await;
            let reply = tokio::time::timeout(Duration::from_secs(1), read_tunnel_frame(&mut ws))
                .await
                .expect("expected HeartbeatAck within 1s");
            assert_eq!(reply, TunnelFrame::HeartbeatAck { seq });
        }
        assert!(
            started.elapsed() >= Duration::from_millis(250),
            "idle session must survive past 250ms with periodic heartbeats"
        );
        let _ = shutdown_tx.send(true);
    });

    let exit = client
        .run_once(&mut shutdown_rx)
        .await
        .expect("idle session with periodic heartbeats must exit cleanly on shutdown");
    assert_eq!(exit, NodeExitReason::Shutdown);
    gw_task.await.expect("gw join");
}

#[tokio::test]
async fn registration_loop_handles_early_heartbeat_before_ack() {
    let pki = TestPki::generate();
    let acceptor = pki.mtls_acceptor();
    let gw_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind gw");
    let gw_addr = gw_listener.local_addr().expect("gw addr");

    let token = "node-token-early-hb-1";
    let cfg = pki.node_config(
        gw_addr,
        token,
        vec![
            LocalBackendConfig::parse(LocalBackendKind::Ollama, "http://127.0.0.1:11434")
                .expect("ollama"),
        ],
        vec![model_spec("llama3.1:8b", LocalBackendKind::Ollama)],
    );

    let client = NodeTunnelClient::new(cfg).expect("client");
    let (shutdown_tx, mut shutdown_rx) = watch::channel(false);

    let gw_task = tokio::spawn(async move {
        let mut ws = accept_authenticated_ws(&acceptor, &gw_listener, token).await;
        assert!(matches!(
            read_tunnel_frame(&mut ws).await,
            TunnelFrame::RegisterModels { .. }
        ));

        // Send Heartbeat BEFORE Ack to verify registration loop replies instead of failing.
        send_tunnel_frame(
            &mut ws,
            &TunnelFrame::Heartbeat {
                seq: 1,
                timestamp_ms: 1_750_000_000_000,
            },
        )
        .await;
        assert_eq!(
            read_tunnel_frame(&mut ws).await,
            TunnelFrame::HeartbeatAck { seq: 1 }
        );

        send_tunnel_frame(
            &mut ws,
            &TunnelFrame::Ack {
                session_id: String::from("sess-early-hb"),
                heartbeat_interval_ms: 15_000,
                accepted_models: 1,
            },
        )
        .await;

        // Verify post-Ack session is healthy by exchanging another heartbeat.
        send_tunnel_frame(
            &mut ws,
            &TunnelFrame::Heartbeat {
                seq: 2,
                timestamp_ms: 1_750_000_000_050,
            },
        )
        .await;
        assert_eq!(
            read_tunnel_frame(&mut ws).await,
            TunnelFrame::HeartbeatAck { seq: 2 }
        );

        let _ = shutdown_tx.send(true);
    });

    let exit = client
        .run_once(&mut shutdown_rx)
        .await
        .expect("early Heartbeat before Ack must succeed");
    assert_eq!(exit, NodeExitReason::Shutdown);
    gw_task.await.expect("gw join");
}

#[tokio::test]
async fn rapid_accept_then_close_backs_off_without_resetting_and_resets_after_stable_session() {
    let pki = TestPki::generate();
    let acceptor = pki.mtls_acceptor();
    let gw_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind gw");
    let gw_addr = gw_listener.local_addr().expect("gw addr");

    let token = "node-token-flap-1";
    let cfg = pki
        .node_config(
            gw_addr,
            token,
            vec![
                LocalBackendConfig::parse(LocalBackendKind::Ollama, "http://127.0.0.1:11434")
                    .expect("ollama"),
            ],
            vec![model_spec("llama3.1:8b", LocalBackendKind::Ollama)],
        )
        .with_reconnect_bounds(40, 320)
        .expect("bounds");

    let client = NodeTunnelClient::new(cfg)
        .expect("client")
        .with_min_stable_session_ms(120);
    let (shutdown_tx, shutdown_rx) = watch::channel(false);

    let gw_task = tokio::spawn(async move {
        let mut disconnect_times = Vec::new();
        let mut connect_times = Vec::new();

        // 3 rapid accept-register-drop flaps (attempt 0 -> 40ms, attempt 1 -> 80ms, attempt 2 -> 160ms).
        for idx in 0..3u32 {
            let mut ws = accept_authenticated_ws(&acceptor, &gw_listener, token).await;
            connect_times.push(Instant::now());
            let _ = read_tunnel_frame(&mut ws).await;
            send_tunnel_frame(
                &mut ws,
                &TunnelFrame::Ack {
                    session_id: format!("sess-flap-{idx}"),
                    heartbeat_interval_ms: 15_000,
                    accepted_models: 1,
                },
            )
            .await;
            disconnect_times.push(Instant::now());
            drop(ws);
        }

        // Connection 4 arrives after attempt 2 backoff (~160ms), NOT ~40ms!
        let mut ws4 = accept_authenticated_ws(&acceptor, &gw_listener, token).await;
        connect_times.push(Instant::now());
        let _ = read_tunnel_frame(&mut ws4).await;
        send_tunnel_frame(
            &mut ws4,
            &TunnelFrame::Ack {
                session_id: String::from("sess-stable-4"),
                heartbeat_interval_ms: 15_000,
                accepted_models: 1,
            },
        )
        .await;

        let flap_gap_3 = connect_times[3].saturating_duration_since(disconnect_times[2]);
        assert!(
            flap_gap_3 >= Duration::from_millis(130),
            "rapid accept-then-close must NOT reset backoff to attempt 0 (expected >= 130ms, got {flap_gap_3:?})"
        );

        // Hold session 4 open past min_stable_session (120ms), then drop so attempt resets to 0 (~40ms, not 320ms).
        tokio::time::sleep(Duration::from_millis(160)).await;
        let stable_drop = Instant::now();
        drop(ws4);

        let mut ws5 = accept_authenticated_ws(&acceptor, &gw_listener, token).await;
        let post_stable_gap = stable_drop.elapsed();
        assert!(
            post_stable_gap < Duration::from_millis(240),
            "stable session should reset reconnect backoff to base delay (expected < 240ms, got {post_stable_gap:?})"
        );
        let _ = read_tunnel_frame(&mut ws5).await;
        send_tunnel_frame(
            &mut ws5,
            &TunnelFrame::Ack {
                session_id: String::from("sess-final-5"),
                heartbeat_interval_ms: 15_000,
                accepted_models: 1,
            },
        )
        .await;
        let _ = shutdown_tx.send(true);
    });

    let exit = client
        .run_with_reconnect(shutdown_rx)
        .await
        .expect("run_with_reconnect");
    assert_eq!(exit, NodeExitReason::Shutdown);
    gw_task.await.expect("gw join");
}

#[tokio::test]
async fn stream_open_rejects_mismatched_and_smuggled_payload_model_without_touching_backend() {
    let pki = TestPki::generate();
    let acceptor = pki.mtls_acceptor();
    let gw_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind gw");
    let gw_addr = gw_listener.local_addr().expect("gw addr");

    let backend_hits = Arc::new(AtomicUsize::new(0));
    let backend_hits_srv = Arc::clone(&backend_hits);
    let backend_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind ollama");
    let backend_addr = backend_listener.local_addr().expect("ollama addr");
    let backend_srv = tokio::spawn(async move {
        while let Ok((mut sock, _)) = backend_listener.accept().await {
            backend_hits_srv.fetch_add(1, Ordering::SeqCst);
            tokio::spawn(async move {
                let mut req = vec![0u8; 2048];
                let _ = sock.read(&mut req).await;
                let body = "{\"message\":{\"content\":\"ok\"},\"done\":true}\n";
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            });
        }
    });

    let token = "node-token-model-auth-1";
    let cfg = pki.node_config(
        gw_addr,
        token,
        vec![
            LocalBackendConfig::parse(
                LocalBackendKind::Ollama,
                &format!("http://127.0.0.1:{}", backend_addr.port()),
            )
            .expect("ollama cfg"),
        ],
        vec![model_spec("llama3.1:8b", LocalBackendKind::Ollama)],
    );
    let client = NodeTunnelClient::new(cfg).expect("client");
    let (shutdown_tx, mut shutdown_rx) = watch::channel(false);

    let hits_check = Arc::clone(&backend_hits);
    let gw_task = tokio::spawn(async move {
        let mut ws = accept_authenticated_ws(&acceptor, &gw_listener, token).await;
        let _ = read_tunnel_frame(&mut ws).await; // RegisterModels
        send_tunnel_frame(
            &mut ws,
            &TunnelFrame::Ack {
                session_id: String::from("sess-model-auth"),
                heartbeat_interval_ms: 15_000,
                accepted_models: 1,
            },
        )
        .await;

        let rejected_cases: [(&str, &[u8], u16); 6] = [
            (
                "req-mismatch",
                br#"{"model":"secret-70b","stream":true}"#,
                403,
            ),
            (
                "req-dup-smuggle",
                br#"{"model":"llama3.1:8b","model":"secret-70b"}"#,
                403,
            ),
            (
                "req-dup-same",
                br#"{"model":"llama3.1:8b","model":"llama3.1:8b"}"#,
                403,
            ),
            ("req-missing", br#"{"messages":[]}"#, 403),
            ("req-empty", br#"{"model":""}"#, 403),
            ("req-invalid-json", b"{not-json", 400),
        ];

        for (req_id, payload, expected_status) in rejected_cases {
            send_tunnel_frame(
                &mut ws,
                &TunnelFrame::StreamOpen {
                    request_id: req_id.to_owned(),
                    model_id: String::from("llama3.1:8b"),
                    target_dialect: Dialect::Ollama,
                    payload: payload.to_vec(),
                },
            )
            .await;
            match read_tunnel_frame(&mut ws).await {
                TunnelFrame::StreamError {
                    request_id,
                    status,
                    message,
                } => {
                    assert_eq!(request_id, req_id);
                    assert_eq!(status, expected_status);
                    assert!(!message.contains("secret-70b"));
                }
                other => panic!("expected StreamError for {req_id}, got {other:?}"),
            }
        }
        assert_eq!(
            hits_check.load(Ordering::SeqCst),
            0,
            "rejected payloads must never contact the local loopback backend"
        );

        // Valid matching model still succeeds cleanly.
        send_tunnel_frame(
            &mut ws,
            &TunnelFrame::StreamOpen {
                request_id: String::from("req-valid"),
                model_id: String::from("llama3.1:8b"),
                target_dialect: Dialect::Ollama,
                payload: br#"{"model":"llama3.1:8b","stream":true}"#.to_vec(),
            },
        )
        .await;
        loop {
            match read_tunnel_frame(&mut ws).await {
                TunnelFrame::StreamChunk { .. } => {}
                TunnelFrame::StreamEnd { request_id, .. } => {
                    assert_eq!(request_id, "req-valid");
                    break;
                }
                other => panic!("unexpected frame on valid stream: {other:?}"),
            }
        }
        assert_eq!(hits_check.load(Ordering::SeqCst), 1);

        let _ = shutdown_tx.send(true);
    });

    let exit = client.run_once(&mut shutdown_rx).await.expect("run_once");
    assert_eq!(exit, NodeExitReason::Shutdown);
    gw_task.await.expect("gw join");
    backend_srv.abort();
}

#[tokio::test]
async fn hung_local_backend_returns_504_and_frees_active_stream_slot() {
    let pki = TestPki::generate();
    let acceptor = pki.mtls_acceptor();
    let gw_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind gw");
    let gw_addr = gw_listener.local_addr().expect("gw addr");

    let backend_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind hung");
    let backend_addr = backend_listener.local_addr().expect("hung addr");
    let backend_srv = tokio::spawn(async move {
        // Request 1: stall before headers.
        {
            let (mut sock, _) = backend_listener.accept().await.expect("accept 1");
            let mut req = vec![0u8; 1024];
            let _ = sock.read(&mut req).await;
            let _ = tokio::time::timeout(Duration::from_secs(2), sock.read(&mut req)).await;
        }
        // Request 2: send headers + 1 chunk, then stall mid-stream.
        {
            let (mut sock, _) = backend_listener.accept().await.expect("accept 2");
            let mut req = vec![0u8; 1024];
            let _ = sock.read(&mut req).await;
            let _ = sock
                .write_all(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nfirst\r\n")
                .await;
            let _ = sock.flush().await;
            let _ = tokio::time::timeout(Duration::from_secs(2), sock.read(&mut req)).await;
        }
        // Request 3: healthy response proving the single active_streams slot was freed.
        {
            let (mut sock, _) = backend_listener.accept().await.expect("accept 3");
            let mut req = vec![0u8; 1024];
            let _ = sock.read(&mut req).await;
            let body = "{\"message\":{\"content\":\"recovered\"},\"done\":true}\n";
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{}",
                body.len(),
                body
            );
            let _ = sock.write_all(resp.as_bytes()).await;
        }
    });

    let token = "node-token-timeout-1";
    let cfg = pki
        .node_config(
            gw_addr,
            token,
            vec![
                LocalBackendConfig::parse(
                    LocalBackendKind::Ollama,
                    &format!("http://127.0.0.1:{}", backend_addr.port()),
                )
                .expect("ollama cfg"),
            ],
            vec![model_spec("llama3.1:8b", LocalBackendKind::Ollama)],
        )
        .with_max_concurrent_streams(1)
        .expect("max 1 stream")
        .with_bridge_timeouts(LocalBridgeTimeouts {
            connect_ms: 500,
            response_headers_ms: 80,
            chunk_idle_ms: 80,
            total_stream_ms: 250,
        })
        .expect("bridge timeouts");

    let client = NodeTunnelClient::new(cfg).expect("client");
    let (shutdown_tx, mut shutdown_rx) = watch::channel(false);

    let gw_task = tokio::spawn(async move {
        let mut ws = accept_authenticated_ws(&acceptor, &gw_listener, token).await;
        let _ = read_tunnel_frame(&mut ws).await; // RegisterModels
        send_tunnel_frame(
            &mut ws,
            &TunnelFrame::Ack {
                session_id: String::from("sess-timeout"),
                heartbeat_interval_ms: 15_000,
                accepted_models: 1,
            },
        )
        .await;

        // 1. Stalled headers -> 504 "local backend timed out".
        send_tunnel_frame(
            &mut ws,
            &TunnelFrame::StreamOpen {
                request_id: String::from("req-stall-hdr"),
                model_id: String::from("llama3.1:8b"),
                target_dialect: Dialect::Ollama,
                payload: br#"{"model":"llama3.1:8b"}"#.to_vec(),
            },
        )
        .await;
        match read_tunnel_frame(&mut ws).await {
            TunnelFrame::StreamError {
                request_id,
                status,
                message,
            } => {
                assert_eq!(request_id, "req-stall-hdr");
                assert_eq!(status, 504);
                assert_eq!(message, "local backend timed out");
            }
            other => panic!("expected 504 StreamError, got {other:?}"),
        }

        // 2. Stalled mid-stream chunk -> delivers first chunk, then 504.
        send_tunnel_frame(
            &mut ws,
            &TunnelFrame::StreamOpen {
                request_id: String::from("req-stall-chunk"),
                model_id: String::from("llama3.1:8b"),
                target_dialect: Dialect::Ollama,
                payload: br#"{"model":"llama3.1:8b"}"#.to_vec(),
            },
        )
        .await;
        let mut saw_chunk = false;
        loop {
            match read_tunnel_frame(&mut ws).await {
                TunnelFrame::StreamChunk { request_id, chunk } => {
                    assert_eq!(request_id, "req-stall-chunk");
                    assert_eq!(chunk, b"first");
                    saw_chunk = true;
                }
                TunnelFrame::StreamError {
                    request_id,
                    status,
                    message,
                } => {
                    assert_eq!(request_id, "req-stall-chunk");
                    assert_eq!(status, 504);
                    assert_eq!(message, "local backend timed out");
                    break;
                }
                other => panic!("unexpected frame on stalled chunk stream: {other:?}"),
            }
        }
        assert!(saw_chunk);

        // 3. Subsequent stream succeeds (proves active_streams capacity slot was freed).
        send_tunnel_frame(
            &mut ws,
            &TunnelFrame::StreamOpen {
                request_id: String::from("req-recovered"),
                model_id: String::from("llama3.1:8b"),
                target_dialect: Dialect::Ollama,
                payload: br#"{"model":"llama3.1:8b"}"#.to_vec(),
            },
        )
        .await;
        let mut body = Vec::new();
        loop {
            match read_tunnel_frame(&mut ws).await {
                TunnelFrame::StreamChunk { request_id, chunk } => {
                    assert_eq!(request_id, "req-recovered");
                    body.extend_from_slice(&chunk);
                }
                TunnelFrame::StreamEnd { request_id, .. } => {
                    assert_eq!(request_id, "req-recovered");
                    break;
                }
                other => panic!("expected clean recovery stream, got {other:?}"),
            }
        }
        assert!(std::str::from_utf8(&body).unwrap().contains("recovered"));

        let _ = shutdown_tx.send(true);
    });

    let exit = client.run_once(&mut shutdown_rx).await.expect("run_once");
    assert_eq!(exit, NodeExitReason::Shutdown);
    gw_task.await.expect("gw join");
    backend_srv.await.expect("backend join");
}

#[test]
fn i11_src_contains_zero_inbound_socket_listeners() {
    let src_dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let entries = std::fs::read_dir(&src_dir).expect("read src dir");
    let mut checked = 0usize;
    for entry in entries {
        let path = entry.expect("dir entry").path();
        if path.extension().and_then(|s| s.to_str()) == Some("rs") {
            let content = std::fs::read_to_string(&path).expect("read rs");
            assert!(
                !content.contains("TcpListener"),
                "I-11 violation: TcpListener found in {}",
                path.display()
            );
            assert!(
                !content.contains("UdpSocket"),
                "I-11 violation: UdpSocket found in {}",
                path.display()
            );
            checked += 1;
        }
    }
    assert!(checked >= 5, "expected all kairem-node src/*.rs files");
}
