//! Invariant I-11: Local Node Outbound-Only & Least Privilege (ADR-007, I-01, I-02, I-03, I-05, I-08, I-11).
//!
//! Real offline end-to-end verification connecting `kairem_node::tunnel_client::NodeTunnelClient`
//! to `kairem_gateway::tunnel::NodeTunnelHub` over loopback TCP, ephemeral in-memory mTLS (`rcgen`
//! + `rustls`/`tokio-rustls`), RFC 6455 WSS, and loopback mock Ollama / vLLM HTTP/1.1 servers.

#![forbid(unsafe_code)]

use std::collections::{HashMap, HashSet};
use std::fs;
use std::net::SocketAddr;
use std::path::Path;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

use http::Request;
use kairem_gateway::abort::abort_channel;
use kairem_gateway::pipeline::codec_for;
use kairem_gateway::tunnel::{
    NodeTunnelHub, NodeTunnelHubConfig, TunnelHubError, build_mtls_server_config,
};
use kairem_ir::tunnel::{LocalBackendKind, LocalModelSpec};
use kairem_ir::{Dialect, FinishReason, ProtocolCodec, StreamEvent};
use kairem_node::config::{
    ConfigError, GatewayEndpointConfig, LocalBackendConfig, LocalBridgeTimeouts, NodeConfig,
    PrivateKeyKind,
};
use kairem_node::tunnel_client::{NodeExitReason, NodeTunnelClient};
use kairem_router::PrefixAffinityKey;
use kairem_security::auth::{ActiveKey, Authenticator};
use kairem_security::node_auth::{
    ClientCertFingerprint, NodeAuthenticator, NodeCredentialRecord, NodeScope,
};
use kairem_security::{Uuid, Zeroizing};
use kairem_sse::SseDecoder;
use rcgen::{
    BasicConstraints, Certificate, CertificateParams, ExtendedKeyUsagePurpose, IsCa, KeyPair,
    KeyUsagePurpose,
};
use rustls::ServerConfig;
use rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{oneshot, watch};
use tokio::task::JoinHandle;
use tokio_rustls::TlsAcceptor;

const BASE_NOW_MS: u64 = 1_750_000_000_000;
const TOKEN_TTL_MS: u64 = 3_600_000;

struct EphemeralPki {
    ca_cert: Certificate,
    ca_key: KeyPair,
    ca_der: CertificateDer<'static>,
    server_der: CertificateDer<'static>,
    server_key: PrivateKeyDer<'static>,
}

struct ClientIdentityCert {
    cert_der: CertificateDer<'static>,
    key_der: Zeroizing<Vec<u8>>,
    fingerprint: ClientCertFingerprint,
}

impl EphemeralPki {
    fn generate() -> Self {
        let mut ca_params = CertificateParams::new(Vec::<String>::new()).expect("ca params");
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        let ca_key = KeyPair::generate().expect("ca key");
        let ca_cert = ca_params.self_signed(&ca_key).expect("self-sign ca");

        let mut server_params =
            CertificateParams::new(vec![String::from("localhost")]).expect("server params");
        server_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        let server_key_pair = KeyPair::generate().expect("server key");
        let server_cert = server_params
            .signed_by(&server_key_pair, &ca_cert, &ca_key)
            .expect("sign server cert");

        Self {
            ca_der: CertificateDer::from(ca_cert.der().to_vec()),
            server_der: CertificateDer::from(server_cert.der().to_vec()),
            server_key: PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
                server_key_pair.serialize_der(),
            )),
            ca_cert,
            ca_key,
        }
    }

    fn issue_client(&self, cn: &str) -> ClientIdentityCert {
        let mut params = CertificateParams::new(vec![cn.to_owned()]).expect("client params");
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
        let key_pair = KeyPair::generate().expect("client key");
        let cert = params
            .signed_by(&key_pair, &self.ca_cert, &self.ca_key)
            .expect("sign client cert");
        let cert_der = CertificateDer::from(cert.der().to_vec());
        let fingerprint = ClientCertFingerprint::from_der(cert_der.as_ref()).expect("cert fp");
        let key_der = Zeroizing::new(key_pair.serialize_der());
        ClientIdentityCert {
            cert_der,
            key_der,
            fingerprint,
        }
    }

    fn mtls_acceptor(&self) -> TlsAcceptor {
        let cfg: Arc<ServerConfig> = build_mtls_server_config(
            vec![self.server_der.clone()],
            self.server_key.clone_key(),
            vec![self.ca_der.clone()],
        )
        .expect("valid mTLS server config");
        TlsAcceptor::from(cfg)
    }

    fn node_config(
        &self,
        gateway_addr: SocketAddr,
        client: &ClientIdentityCert,
        token: &str,
        backends: Vec<LocalBackendConfig>,
        models: Vec<LocalModelSpec>,
    ) -> NodeConfig {
        let gateway = GatewayEndpointConfig::parse(
            &format!("wss://127.0.0.1:{}/v1/node/tunnel", gateway_addr.port()),
            Some(String::from("localhost")),
        )
        .expect("valid gateway endpoint");

        NodeConfig::new(
            gateway,
            Zeroizing::new(token.to_owned()),
            vec![client.cert_der.clone()],
            PrivateKeyKind::Pkcs8,
            client.key_der.clone(),
            vec![self.ca_der.clone()],
            backends,
            models,
        )
        .expect("valid node config")
    }
}

fn uuid(n: u128) -> Uuid {
    Uuid::from_u128(n)
}

fn pepper(seed: u8) -> Zeroizing<[u8; 32]> {
    let mut bytes = [0u8; 32];
    bytes[0] = seed;
    bytes[31] = seed.wrapping_add(11);
    Zeroizing::new(bytes)
}

fn make_node_auth() -> NodeAuthenticator {
    NodeAuthenticator::new(pepper(0x42), std::iter::empty()).expect("node authenticator")
}

#[allow(clippy::too_many_arguments)]
fn register_node_cred(
    auth: &mut NodeAuthenticator,
    token: &str,
    node_id: Uuid,
    tenant_id: Uuid,
    cert: &ClientIdentityCert,
    issued_at_ms: u64,
    expires_at_ms: u64,
    allowed_models: Vec<String>,
) {
    let digest = auth.digest(token.as_bytes());
    let scope = NodeScope::inference_only(allowed_models).expect("node scope");
    let record = NodeCredentialRecord::new(
        digest,
        node_id,
        tenant_id,
        cert.fingerprint,
        issued_at_ms,
        expires_at_ms,
        scope,
    )
    .expect("node credential");
    auth.register(record).expect("register node credential");
}

fn make_http_auth() -> Authenticator {
    let seeder = Authenticator::new(pepper(0x99), std::iter::empty()).expect("seeder");
    let key_a =
        ActiveKey::new(seeder.digest(b"krm_tenant_a_key"), uuid(0xA1), uuid(0xA01)).expect("key a");
    let key_b =
        ActiveKey::new(seeder.digest(b"krm_tenant_b_key"), uuid(0xB2), uuid(0xB02)).expect("key b");
    Authenticator::new(pepper(0x99), [key_a, key_b]).expect("http auth")
}

fn ollama_spec(model_id: &str) -> LocalModelSpec {
    LocalModelSpec {
        model_id: model_id.to_owned(),
        backend: LocalBackendKind::Ollama,
        max_context_tokens: 32_768,
        supports_tools: true,
        supports_vision: false,
        supports_structured_json: true,
    }
}

fn openai_spec(model_id: &str) -> LocalModelSpec {
    LocalModelSpec {
        model_id: model_id.to_owned(),
        backend: LocalBackendKind::OpenAiCompatible,
        max_context_tokens: 65_536,
        supports_tools: true,
        supports_vision: false,
        supports_structured_json: true,
    }
}

fn spawn_gateway_accept_loop(
    listener: TcpListener,
    acceptor: TlsAcceptor,
    hub: NodeTunnelHub,
    accept_counter: Option<Arc<AtomicUsize>>,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            if let Some(counter) = &accept_counter {
                counter.fetch_add(1, Ordering::SeqCst);
            }
            let acceptor = acceptor.clone();
            let hub = hub.clone();
            tokio::spawn(async move {
                let _ = hub.accept_mtls_connection(&acceptor, stream).await;
            });
        }
    })
}

async fn wait_for_node_models(
    hub: &NodeTunnelHub,
    tenant_id: Uuid,
    expected_node: Uuid,
    expected_count: usize,
) {
    for _ in 0..400 {
        let nodes = hub.active_nodes_for_tenant(tenant_id);
        if nodes
            .iter()
            .any(|(id, models)| *id == expected_node && models.len() >= expected_count)
        {
            return;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    panic!("timed out waiting for node {expected_node} to register {expected_count} models");
}

async fn read_http_request(sock: &mut TcpStream) -> Option<(String, Vec<u8>)> {
    let mut buf = Vec::with_capacity(2048);
    let mut tmp = [0u8; 2048];
    let header_end = loop {
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
        let n = sock.read(&mut tmp).await.ok()?;
        if n == 0 {
            return None;
        }
        buf.extend_from_slice(&tmp[..n]);
    };

    let head = std::str::from_utf8(&buf[..header_end - 4]).ok()?;
    let mut lines = head.lines();
    let request_line = lines.next()?.to_owned();
    let content_length = lines
        .find_map(|line| {
            let (name, val) = line.split_once(':')?;
            if name.trim().eq_ignore_ascii_case("content-length") {
                val.trim().parse::<usize>().ok()
            } else {
                None
            }
        })
        .unwrap_or(0);

    let mut body = buf.split_off(header_end);
    while body.len() < content_length {
        let n = sock.read(&mut tmp).await.ok()?;
        if n == 0 {
            break;
        }
        body.extend_from_slice(&tmp[..n]);
    }
    body.truncate(content_length);
    Some((request_line, body))
}

type CapturedRequests = Arc<Mutex<Vec<(String, Vec<u8>)>>>;

async fn spawn_mock_ollama_server(
    hits: Arc<AtomicUsize>,
    captured_bodies: CapturedRequests,
) -> (SocketAddr, JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind ollama");
    let addr = listener.local_addr().expect("ollama addr");
    let handle = tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            let hits = Arc::clone(&hits);
            let captured = Arc::clone(&captured_bodies);
            tokio::spawn(async move {
                let Some((req_line, body)) = read_http_request(&mut sock).await else {
                    return;
                };
                hits.fetch_add(1, Ordering::SeqCst);
                if let Ok(mut guard) = captured.lock() {
                    guard.push((req_line, body));
                }

                let head = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Type: application/x-ndjson\r\n\r\n";
                if sock.write_all(head.as_bytes()).await.is_err() {
                    return;
                }

                let lines = [
                    "{\"model\":\"local/qwen3-coder:32b\",\"message\":{\"role\":\"assistant\",\"content\":\"Hello \"},\"done\":false}\n",
                    "{\"model\":\"local/qwen3-coder:32b\",\"message\":{\"role\":\"assistant\",\"content\":\"from local GPU\"},\"done\":false}\n",
                    "{\"model\":\"local/qwen3-coder:32b\",\"message\":{\"role\":\"assistant\",\"content\":\"\"},\"done\":true,\"done_reason\":\"stop\",\"prompt_eval_count\":12,\"eval_count\":5}\n",
                ];
                for line in lines {
                    let wire = format!("{:x}\r\n{}\r\n", line.len(), line);
                    if sock.write_all(wire.as_bytes()).await.is_err() {
                        return;
                    }
                    let _ = sock.flush().await;
                }
                let _ = sock.write_all(b"0\r\n\r\n").await;
                let _ = sock.flush().await;
            });
        }
    });
    (addr, handle)
}

async fn spawn_mock_vllm_server(
    sse_body: Vec<u8>,
    hits: Arc<AtomicUsize>,
    captured_bodies: CapturedRequests,
) -> (SocketAddr, JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind vllm");
    let addr = listener.local_addr().expect("vllm addr");
    let handle = tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            let sse_body = sse_body.clone();
            let hits = Arc::clone(&hits);
            let captured = Arc::clone(&captured_bodies);
            tokio::spawn(async move {
                let Some((req_line, body)) = read_http_request(&mut sock).await else {
                    return;
                };
                hits.fetch_add(1, Ordering::SeqCst);
                if let Ok(mut guard) = captured.lock() {
                    guard.push((req_line, body));
                }

                let head = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Length: {}\r\n\r\n",
                    sse_body.len()
                );
                let _ = sock.write_all(head.as_bytes()).await;
                let _ = sock.write_all(&sse_body).await;
                let _ = sock.flush().await;
            });
        }
    });
    (addr, handle)
}

async fn spawn_infinite_mock_vllm_gpu(
    tokens_emitted: Arc<AtomicUsize>,
) -> (SocketAddr, oneshot::Receiver<Instant>, JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind infinite gpu");
    let addr = listener.local_addr().expect("infinite gpu addr");
    let (halted_tx, halted_rx) = oneshot::channel();
    let handle = tokio::spawn(async move {
        let Ok((mut sock, _)) = listener.accept().await else {
            return;
        };
        let _ = sock.set_nodelay(true);
        let Some((_req_line, _body)) = read_http_request(&mut sock).await else {
            return;
        };

        let head =
            "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nConnection: close\r\n\r\n";
        if sock.write_all(head.as_bytes()).await.is_err() {
            let _ = halted_tx.send(Instant::now());
            return;
        }
        let first = b"data: {\"id\":\"chatcmpl-inf\",\"choices\":[{\"index\":0,\"delta\":{\"content\":\"tok-0\"},\"finish_reason\":null}]}\n\n";
        if sock.write_all(first).await.is_err() || sock.flush().await.is_err() {
            let _ = halted_tx.send(Instant::now());
            return;
        }
        tokens_emitted.fetch_add(1, Ordering::SeqCst);

        let mut eof_buf = [0u8; 64];
        loop {
            tokio::select! {
                biased;
                res = sock.read(&mut eof_buf) => {
                    if matches!(res, Ok(0) | Err(_)) {
                        let _ = halted_tx.send(Instant::now());
                        return;
                    }
                }
                () = tokio::time::sleep(Duration::from_millis(2)) => {
                    let chunk = b"data: {\"id\":\"chatcmpl-inf\",\"choices\":[{\"index\":0,\"delta\":{\"content\":\"x\"},\"finish_reason\":null}]}\n\n";
                    if sock.write_all(chunk).await.is_err() || sock.flush().await.is_err() {
                        let _ = halted_tx.send(Instant::now());
                        return;
                    }
                    tokens_emitted.fetch_add(1, Ordering::SeqCst);
                }
            }
        }
    });
    (addr, halted_rx, handle)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn outbound_mtls_node_serves_cross_dialect_anthropic_to_ollama_and_fast_path_vllm() {
    let pki = EphemeralPki::generate();
    let cert_a = pki.issue_client("node-a.local");
    let tenant_a = uuid(0xA1);
    let node_a = uuid(0x1001);

    let mut node_auth = make_node_auth();
    register_node_cred(
        &mut node_auth,
        "ntok_tenant_a_e2e",
        node_a,
        tenant_a,
        &cert_a,
        BASE_NOW_MS - 1_000,
        BASE_NOW_MS + TOKEN_TTL_MS,
        vec![
            String::from("local/qwen3-coder:32b"),
            String::from("local/vllm-deepseek"),
        ],
    );
    let hub = NodeTunnelHub::new(
        Arc::new(RwLock::new(node_auth)),
        PrefixAffinityKey::new([0x11; 32]),
    )
    .with_clock(Arc::new(|| BASE_NOW_MS));

    let ollama_hits = Arc::new(AtomicUsize::new(0));
    let ollama_captured = Arc::new(Mutex::new(Vec::new()));
    let (ollama_addr, ollama_srv) =
        spawn_mock_ollama_server(Arc::clone(&ollama_hits), Arc::clone(&ollama_captured)).await;

    let vllm_sse = b"data: {\"id\":\"chatcmpl-vllm-1\",\"object\":\"chat.completion.chunk\",\"choices\":[{\"index\":0,\"delta\":{\"content\":\"vllm-fast-path\"},\"finish_reason\":null}],\"x_vllm_raw\":true}\n\ndata: [DONE]\n\n".to_vec();
    let vllm_hits = Arc::new(AtomicUsize::new(0));
    let vllm_captured = Arc::new(Mutex::new(Vec::new()));
    let (vllm_addr, vllm_srv) = spawn_mock_vllm_server(
        vllm_sse.clone(),
        Arc::clone(&vllm_hits),
        Arc::clone(&vllm_captured),
    )
    .await;

    let gw_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind gw");
    let gw_addr = gw_listener.local_addr().expect("gw addr");
    let gw_srv = spawn_gateway_accept_loop(gw_listener, pki.mtls_acceptor(), hub.clone(), None);

    let cfg = pki
        .node_config(
            gw_addr,
            &cert_a,
            "ntok_tenant_a_e2e",
            vec![
                LocalBackendConfig::parse(
                    LocalBackendKind::Ollama,
                    &format!("http://127.0.0.1:{}", ollama_addr.port()),
                )
                .expect("ollama backend"),
                LocalBackendConfig::parse(
                    LocalBackendKind::OpenAiCompatible,
                    &format!("http://127.0.0.1:{}", vllm_addr.port()),
                )
                .expect("vllm backend"),
            ],
            vec![
                ollama_spec("local/qwen3-coder:32b"),
                openai_spec("local/vllm-deepseek"),
            ],
        )
        .with_reconnect_bounds(20, 100)
        .expect("reconnect bounds");

    let client = NodeTunnelClient::new(cfg).expect("node client");
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let node_task = tokio::spawn(async move { client.run_with_reconnect(shutdown_rx).await });

    wait_for_node_models(&hub, tenant_a, node_a, 2).await;

    let http_auth = make_http_auth();
    let tenant_a_req = Request::builder()
        .header("authorization", "Bearer krm_tenant_a_key")
        .body(())
        .expect("tenant a req");

    // 1. Cross-dialect Anthropic -> Ollama -> Anthropic SSE
    let anthropic_req = br#"{
        "model": "local/qwen3-coder:32b",
        "max_tokens": 128,
        "stream": true,
        "messages": [{"role": "user", "content": "Say hello from local GPU"}]
    }"#
    .to_vec();

    let (_abort_h1, abort_s1) = abort_channel();
    let mut handle = hub
        .dispatch_http_stream(
            &http_auth,
            &tenant_a_req,
            "local/qwen3-coder:32b",
            Dialect::Anthropic,
            anthropic_req,
            Some(b"prefix-anthropic"),
            abort_s1,
        )
        .await
        .expect("dispatch cross-dialect stream");
    assert_eq!(handle.node_id(), node_a);

    let mut sse_wire = Vec::new();
    while let Some(res) = tokio::time::timeout(Duration::from_secs(3), handle.next_chunk())
        .await
        .expect("chunk timeout")
    {
        sse_wire.extend_from_slice(&res.expect("translated Anthropic SSE chunk"));
    }

    let sse_text = std::str::from_utf8(&sse_wire).expect("valid UTF-8 SSE");
    assert!(sse_text.contains("event: message_start"), "{sse_text}");
    assert!(
        sse_text.contains("event: content_block_delta"),
        "{sse_text}"
    );
    assert!(sse_text.contains("event: message_stop"), "{sse_text}");

    let mut decoder = SseDecoder::new();
    let mut events = Vec::new();
    for frame in decoder.feed(&sse_wire).expect("decode SSE") {
        events.extend(
            codec_for(Dialect::Anthropic)
                .decode_stream_event(frame.event.as_deref(), frame.data.as_bytes())
                .expect("decode Anthropic event"),
        );
    }
    let assembled_text: String = events
        .iter()
        .filter_map(|ev| match ev {
            StreamEvent::TextDelta { text } => Some(text.as_str()),
            _ => None,
        })
        .collect();
    assert_eq!(assembled_text, "Hello from local GPU");
    assert!(events.iter().any(|ev| matches!(
        ev,
        StreamEvent::Done {
            finish_reason: FinishReason::Stop
        }
    )));

    assert_eq!(ollama_hits.load(Ordering::SeqCst), 1);
    {
        let guard = ollama_captured.lock().expect("ollama captured lock");
        let (req_line, body) = &guard[0];
        assert!(req_line.starts_with("POST /api/chat "), "{req_line}");
        let parsed: serde_json::Value =
            serde_json::from_slice(body).expect("translated Ollama JSON");
        assert_eq!(parsed["model"], "local/qwen3-coder:32b");
        assert_eq!(parsed["stream"], true);
    }

    // 2. Same-dialect OpenAI fast-path -> vLLM -> verbatim SSE
    let openai_payload = br#"{"model":"local/vllm-deepseek","stream":true,"messages":[{"role":"user","content":"fast"}],"x_vllm_extra":{"temperature":1.00}}"#.to_vec();
    let (_abort_h2, abort_s2) = abort_channel();
    let mut fast_handle = hub
        .dispatch_http_stream(
            &http_auth,
            &tenant_a_req,
            "local/vllm-deepseek",
            Dialect::OpenAi,
            openai_payload.clone(),
            Some(b"prefix-vllm"),
            abort_s2,
        )
        .await
        .expect("dispatch fast-path stream");
    assert_eq!(fast_handle.node_id(), node_a);

    let mut fast_wire = Vec::new();
    while let Some(res) = tokio::time::timeout(Duration::from_secs(3), fast_handle.next_chunk())
        .await
        .expect("fast chunk timeout")
    {
        fast_wire.extend_from_slice(&res.expect("verbatim vLLM SSE chunk"));
    }
    assert_eq!(fast_wire, vllm_sse);
    assert_eq!(vllm_hits.load(Ordering::SeqCst), 1);
    {
        let guard = vllm_captured.lock().expect("vllm captured lock");
        let (req_line, body) = &guard[0];
        assert!(
            req_line.starts_with("POST /v1/chat/completions "),
            "{req_line}"
        );
        assert_eq!(body, &openai_payload, "fast-path must preserve exact bytes");
    }

    let _ = shutdown_tx.send(true);
    let exit = tokio::time::timeout(Duration::from_secs(3), node_task)
        .await
        .expect("node exit timeout")
        .expect("node join")
        .expect("node ok");
    assert_eq!(exit, NodeExitReason::Shutdown);

    gw_srv.abort();
    ollama_srv.abort();
    vllm_srv.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn strict_cross_tenant_isolation_and_auth_rejection_matrix_i03_i11() {
    let pki = EphemeralPki::generate();
    let cert_a = pki.issue_client("tenant-a-node.local");
    let cert_b = pki.issue_client("tenant-b-node.local");
    let cert_expired = pki.issue_client("expired-node.local");
    let tenant_a = uuid(0xA1);
    let tenant_b = uuid(0xB2);
    let node_a = uuid(0x2001);
    let node_expired = uuid(0x2002);

    let mut node_auth = make_node_auth();
    register_node_cred(
        &mut node_auth,
        "ntok_tenant_a_secret",
        node_a,
        tenant_a,
        &cert_a,
        BASE_NOW_MS - 1_000,
        BASE_NOW_MS + TOKEN_TTL_MS,
        vec![String::from("local/qwen3-coder:32b")],
    );
    register_node_cred(
        &mut node_auth,
        "ntok_expired_secret",
        node_expired,
        tenant_a,
        &cert_expired,
        BASE_NOW_MS - 10_000,
        BASE_NOW_MS - 1,
        vec![String::from("local/qwen3-coder:32b")],
    );

    let hub = NodeTunnelHub::new(
        Arc::new(RwLock::new(node_auth)),
        PrefixAffinityKey::new([0x22; 32]),
    )
    .with_clock(Arc::new(|| BASE_NOW_MS));

    let ollama_hits = Arc::new(AtomicUsize::new(0));
    let ollama_captured = Arc::new(Mutex::new(Vec::new()));
    let (ollama_addr, ollama_srv) =
        spawn_mock_ollama_server(Arc::clone(&ollama_hits), Arc::clone(&ollama_captured)).await;

    let accept_count = Arc::new(AtomicUsize::new(0));
    let gw_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind gw");
    let gw_addr = gw_listener.local_addr().expect("gw addr");
    let gw_srv = spawn_gateway_accept_loop(
        gw_listener,
        pki.mtls_acceptor(),
        hub.clone(),
        Some(Arc::clone(&accept_count)),
    );

    let ollama_backend = || {
        vec![
            LocalBackendConfig::parse(
                LocalBackendKind::Ollama,
                &format!("http://127.0.0.1:{}", ollama_addr.port()),
            )
            .expect("ollama backend"),
        ]
    };

    // Bring Tenant A's legitimate node online.
    let cfg_a = pki
        .node_config(
            gw_addr,
            &cert_a,
            "ntok_tenant_a_secret",
            ollama_backend(),
            vec![ollama_spec("local/qwen3-coder:32b")],
        )
        .with_reconnect_bounds(20, 100)
        .expect("bounds");
    let client_a = NodeTunnelClient::new(cfg_a).expect("client a");
    let (shutdown_a_tx, shutdown_a_rx) = watch::channel(false);
    let node_a_task = tokio::spawn(async move { client_a.run_with_reconnect(shutdown_a_rx).await });

    wait_for_node_models(&hub, tenant_a, node_a, 1).await;
    let http_auth = make_http_auth();

    // 1. Tenant B with spoofed x-tenant-id pointing at Tenant A -> ModelNotFound, 0 hits to Tenant A GPU.
    let tenant_b_spoofed = Request::builder()
        .header("authorization", "Bearer krm_tenant_b_key")
        .header("x-tenant-id", tenant_a.to_string())
        .body(())
        .expect("tenant b req");
    let (_ah1, asig1) = abort_channel();
    let err_b = hub
        .dispatch_http_stream(
            &http_auth,
            &tenant_b_spoofed,
            "local/qwen3-coder:32b",
            Dialect::Ollama,
            b"{\"model\":\"local/qwen3-coder:32b\"}".to_vec(),
            None,
            asig1,
        )
        .await
        .expect_err("Tenant B must never access Tenant A node");
    assert_eq!(err_b, TunnelHubError::ModelNotFound);
    assert!(hub.active_nodes_for_tenant(tenant_b).is_empty());
    assert_eq!(ollama_hits.load(Ordering::SeqCst), 0);

    // 2. Unauthenticated HTTP request -> Unauthorized, 0 hits to Tenant A GPU.
    let unauth_req = Request::builder().body(()).expect("unauth req");
    let (_ah2, asig2) = abort_channel();
    let err_unauth = hub
        .dispatch_http_stream(
            &http_auth,
            &unauth_req,
            "local/qwen3-coder:32b",
            Dialect::Ollama,
            b"{\"model\":\"local/qwen3-coder:32b\"}".to_vec(),
            None,
            asig2,
        )
        .await
        .expect_err("unauthenticated request must fail closed");
    assert_eq!(err_unauth, TunnelHubError::Unauthorized);
    assert_eq!(ollama_hits.load(Ordering::SeqCst), 0);

    // 3. T-04: Valid CA-signed cert from Tenant B paired with Tenant A's stolen token -> AuthRejected, 0 retries.
    let before_t04 = accept_count.load(Ordering::SeqCst);
    let cfg_stolen = pki
        .node_config(
            gw_addr,
            &cert_b,
            "ntok_tenant_a_secret",
            ollama_backend(),
            vec![ollama_spec("local/qwen3-coder:32b")],
        )
        .with_reconnect_bounds(20, 100)
        .expect("bounds");
    let stolen_client = NodeTunnelClient::new(cfg_stolen).expect("stolen client");
    let (_s_tx, s_rx) = watch::channel(false);
    let stolen_exit = tokio::time::timeout(
        Duration::from_secs(3),
        stolen_client.run_with_reconnect(s_rx),
    )
    .await
    .expect("stolen timeout")
    .expect("stolen exit");
    assert_eq!(stolen_exit, NodeExitReason::AuthRejected);
    assert_eq!(
        accept_count.load(Ordering::SeqCst),
        before_t04 + 1,
        "AuthRejected on cert mismatch must not retry"
    );

    // 4. Expired node_token with matching cert -> AuthRejected, 0 retries.
    let before_expired = accept_count.load(Ordering::SeqCst);
    let cfg_expired = pki
        .node_config(
            gw_addr,
            &cert_expired,
            "ntok_expired_secret",
            ollama_backend(),
            vec![ollama_spec("local/qwen3-coder:32b")],
        )
        .with_reconnect_bounds(20, 100)
        .expect("bounds");
    let expired_client = NodeTunnelClient::new(cfg_expired).expect("expired client");
    let (_e_tx, e_rx) = watch::channel(false);
    let expired_exit = tokio::time::timeout(
        Duration::from_secs(3),
        expired_client.run_with_reconnect(e_rx),
    )
    .await
    .expect("expired timeout")
    .expect("expired exit");
    assert_eq!(expired_exit, NodeExitReason::AuthRejected);
    assert_eq!(
        accept_count.load(Ordering::SeqCst),
        before_expired + 1,
        "AuthRejected on expired token must not retry"
    );
    assert_eq!(ollama_hits.load(Ordering::SeqCst), 0);

    let _ = shutdown_a_tx.send(true);
    let exit_a = tokio::time::timeout(Duration::from_secs(3), node_a_task)
        .await
        .expect("node a timeout")
        .expect("node a join")
        .expect("node a ok");
    assert_eq!(exit_a, NodeExitReason::Shutdown);

    gw_srv.abort();
    ollama_srv.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn instant_revocation_drops_active_session_halts_local_gpu_under_50ms_and_blocks_reconnect() {
    let pki = EphemeralPki::generate();
    let cert_a = pki.issue_client("node-revoke.local");
    let tenant_a = uuid(0xA1);
    let node_a = uuid(0x3001);
    let token = "ntok_revoke_instant_e2e";

    let mut node_auth = make_node_auth();
    register_node_cred(
        &mut node_auth,
        token,
        node_a,
        tenant_a,
        &cert_a,
        BASE_NOW_MS - 1_000,
        BASE_NOW_MS + TOKEN_TTL_MS,
        vec![String::from("local/vllm-infinite")],
    );
    let hub = NodeTunnelHub::new(
        Arc::new(RwLock::new(node_auth)),
        PrefixAffinityKey::new([0x33; 32]),
    )
    .with_clock(Arc::new(|| BASE_NOW_MS));

    let tokens_emitted = Arc::new(AtomicUsize::new(0));
    let (gpu_addr, halted_rx, gpu_srv) =
        spawn_infinite_mock_vllm_gpu(Arc::clone(&tokens_emitted)).await;

    let gw_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind gw");
    let gw_addr = gw_listener.local_addr().expect("gw addr");
    let gw_srv = spawn_gateway_accept_loop(gw_listener, pki.mtls_acceptor(), hub.clone(), None);

    let make_cfg = || {
        pki.node_config(
            gw_addr,
            &cert_a,
            token,
            vec![
                LocalBackendConfig::parse(
                    LocalBackendKind::OpenAiCompatible,
                    &format!("http://127.0.0.1:{}", gpu_addr.port()),
                )
                .expect("vllm backend"),
            ],
            vec![openai_spec("local/vllm-infinite")],
        )
        .with_reconnect_bounds(20, 100)
        .expect("bounds")
    };

    let client = NodeTunnelClient::new(make_cfg()).expect("node client");
    let (_shutdown_tx, shutdown_rx) = watch::channel(false);
    let node_task = tokio::spawn(async move { client.run_with_reconnect(shutdown_rx).await });

    wait_for_node_models(&hub, tenant_a, node_a, 1).await;

    let http_auth = make_http_auth();
    let req = Request::builder()
        .header("authorization", "Bearer krm_tenant_a_key")
        .body(())
        .expect("req");
    let (_abort_h, abort_s) = abort_channel();
    let mut handle = hub
        .dispatch_http_stream(
            &http_auth,
            &req,
            "local/vllm-infinite",
            Dialect::OpenAi,
            b"{\"model\":\"local/vllm-infinite\",\"stream\":true,\"messages\":[]}".to_vec(),
            None,
            abort_s,
        )
        .await
        .expect("dispatch infinite stream");

    // Wait for the first live token chunk to confirm end-to-end GPU streaming is active.
    let first_chunk = tokio::time::timeout(Duration::from_secs(3), handle.next_chunk())
        .await
        .expect("first chunk timeout")
        .expect("stream open")
        .expect("first chunk ok");
    assert!(!first_chunk.is_empty());

    // Revoke the node while the GPU stream is active.
    let revoke_at = Instant::now();
    let revoked = hub.revoke_node(node_a, "workstation revoked").await;
    assert!(revoked, "revoke_node must report active node revocation");

    // (b) Local GPU must halt within < 50ms of revocation and stop generating tokens.
    let halted_at = tokio::time::timeout(Duration::from_secs(1), halted_rx)
        .await
        .expect("gpu halt timeout")
        .expect("gpu halt signal");
    let halt_latency = halted_at.saturating_duration_since(revoke_at);
    assert!(
        halt_latency < Duration::from_millis(50),
        "revocation must halt local GPU within < 50ms, took {halt_latency:?}"
    );
    let frozen_count = tokens_emitted.load(Ordering::SeqCst);
    tokio::time::sleep(Duration::from_millis(20)).await;
    assert_eq!(
        tokens_emitted.load(Ordering::SeqCst),
        frozen_count,
        "local GPU token count must freeze after revocation"
    );

    // (a) Client stream must terminate cleanly.
    let mut saw_terminal = false;
    for _ in 0..512 {
        match tokio::time::timeout(Duration::from_secs(1), handle.next_chunk())
            .await
            .expect("stream termination timeout")
        {
            Some(Ok(_)) => continue,
            Some(Err(TunnelHubError::NodeDisconnected)) | None => {
                saw_terminal = true;
                break;
            }
            Some(Err(other)) => panic!("unexpected stream error after revoke: {other:?}"),
        }
    }
    assert!(saw_terminal, "client stream must terminate on revocation");
    assert!(hub.active_nodes_for_tenant(tenant_a).is_empty());

    // (c) NodeTunnelClient::run_with_reconnect must exit cleanly with NodeExitReason::Revoked.
    let exit = tokio::time::timeout(Duration::from_secs(3), node_task)
        .await
        .expect("node revoke exit timeout")
        .expect("node join")
        .expect("node ok");
    assert_eq!(
        exit,
        NodeExitReason::Revoked {
            reason: String::from("workstation revoked"),
        }
    );

    // (d) Fresh NodeTunnelClient attempt with the revoked token must immediately exit AuthRejected.
    let fresh_client = NodeTunnelClient::new(make_cfg()).expect("fresh client");
    let (_fresh_tx, fresh_rx) = watch::channel(false);
    let fresh_exit = tokio::time::timeout(
        Duration::from_secs(3),
        fresh_client.run_with_reconnect(fresh_rx),
    )
    .await
    .expect("fresh reconnect timeout")
    .expect("fresh exit");
    assert_eq!(fresh_exit, NodeExitReason::AuthRejected);

    gw_srv.abort();
    gpu_srv.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn client_abort_propagates_over_mtls_wss_and_halts_local_gpu_under_50ms_i08() {
    let pki = EphemeralPki::generate();
    let cert_a = pki.issue_client("node-abort.local");
    let tenant_a = uuid(0xA1);
    let node_a = uuid(0x4001);

    let mut node_auth = make_node_auth();
    register_node_cred(
        &mut node_auth,
        "ntok_abort_e2e",
        node_a,
        tenant_a,
        &cert_a,
        BASE_NOW_MS - 1_000,
        BASE_NOW_MS + TOKEN_TTL_MS,
        vec![String::from("local/vllm-infinite")],
    );
    let hub = NodeTunnelHub::new(
        Arc::new(RwLock::new(node_auth)),
        PrefixAffinityKey::new([0x44; 32]),
    )
    .with_clock(Arc::new(|| BASE_NOW_MS));

    let tokens_emitted = Arc::new(AtomicUsize::new(0));
    let (gpu_addr, halted_rx, gpu_srv) =
        spawn_infinite_mock_vllm_gpu(Arc::clone(&tokens_emitted)).await;

    let gw_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind gw");
    let gw_addr = gw_listener.local_addr().expect("gw addr");
    let gw_srv = spawn_gateway_accept_loop(gw_listener, pki.mtls_acceptor(), hub.clone(), None);

    let cfg = pki
        .node_config(
            gw_addr,
            &cert_a,
            "ntok_abort_e2e",
            vec![
                LocalBackendConfig::parse(
                    LocalBackendKind::OpenAiCompatible,
                    &format!("http://127.0.0.1:{}", gpu_addr.port()),
                )
                .expect("vllm backend"),
            ],
            vec![openai_spec("local/vllm-infinite")],
        )
        .with_reconnect_bounds(20, 100)
        .expect("bounds");

    let client = NodeTunnelClient::new(cfg).expect("node client");
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let node_task = tokio::spawn(async move { client.run_with_reconnect(shutdown_rx).await });

    wait_for_node_models(&hub, tenant_a, node_a, 1).await;

    let http_auth = make_http_auth();
    let req = Request::builder()
        .header("authorization", "Bearer krm_tenant_a_key")
        .body(())
        .expect("req");
    let (_abort_h, abort_s) = abort_channel();
    let mut handle = hub
        .dispatch_http_stream(
            &http_auth,
            &req,
            "local/vllm-infinite",
            Dialect::OpenAi,
            b"{\"model\":\"local/vllm-infinite\",\"stream\":true,\"messages\":[]}".to_vec(),
            None,
            abort_s,
        )
        .await
        .expect("dispatch infinite stream");

    let first_chunk = tokio::time::timeout(Duration::from_secs(3), handle.next_chunk())
        .await
        .expect("first chunk timeout")
        .expect("stream open")
        .expect("first chunk ok");
    assert!(!first_chunk.is_empty());

    // Client aborts and drops NodeStreamHandle -> StreamCancel propagates over mTLS WSS to local GPU.
    let abort_at = Instant::now();
    handle.abort();
    drop(handle);

    let halted_at = tokio::time::timeout(Duration::from_secs(1), halted_rx)
        .await
        .expect("gpu halt timeout")
        .expect("gpu halt signal");
    let abort_latency = halted_at.saturating_duration_since(abort_at);
    assert!(
        abort_latency < Duration::from_millis(50),
        "I-08 abort must halt local GPU within < 50ms, took {abort_latency:?}"
    );

    let frozen_count = tokens_emitted.load(Ordering::SeqCst);
    tokio::time::sleep(Duration::from_millis(20)).await;
    assert_eq!(
        tokens_emitted.load(Ordering::SeqCst),
        frozen_count,
        "local GPU token generation must freeze after client abort"
    );

    // Aborting one stream must keep the underlying node tunnel session healthy.
    assert_eq!(hub.active_nodes_for_tenant(tenant_a).len(), 1);

    let _ = shutdown_tx.send(true);
    let exit = tokio::time::timeout(Duration::from_secs(3), node_task)
        .await
        .expect("node exit timeout")
        .expect("node join")
        .expect("node ok");
    assert_eq!(exit, NodeExitReason::Shutdown);

    gw_srv.abort();
    gpu_srv.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn transient_gateway_drop_reconnects_within_budget_and_resumes_inference() {
    let pki = EphemeralPki::generate();
    let cert_a = pki.issue_client("node-reconnect.local");
    let tenant_a = uuid(0xA1);
    let node_a = uuid(0x5001);

    let mut node_auth = make_node_auth();
    register_node_cred(
        &mut node_auth,
        "ntok_reconnect_e2e",
        node_a,
        tenant_a,
        &cert_a,
        BASE_NOW_MS - 1_000,
        BASE_NOW_MS + TOKEN_TTL_MS,
        vec![String::from("local/qwen3-coder:32b")],
    );
    let hub = NodeTunnelHub::new(
        Arc::new(RwLock::new(node_auth)),
        PrefixAffinityKey::new([0x55; 32]),
    )
    .with_clock(Arc::new(|| BASE_NOW_MS));

    let ollama_hits = Arc::new(AtomicUsize::new(0));
    let ollama_captured = Arc::new(Mutex::new(Vec::new()));
    let (ollama_addr, ollama_srv) =
        spawn_mock_ollama_server(Arc::clone(&ollama_hits), Arc::clone(&ollama_captured)).await;

    let gw_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind gw");
    let gw_addr = gw_listener.local_addr().expect("gw addr");
    let acceptor = pki.mtls_acceptor();
    let hub_accept = hub.clone();

    let (drop_session_tx, drop_session_rx) = oneshot::channel::<()>();
    let (second_accepted_tx, second_accepted_rx) = oneshot::channel::<()>();

    // Accept connection 1 through an abortable duplex bridge so we can transiently drop TCP/WSS,
    // then immediately resume accepting on the exact same bound loopback port for connection 2.
    let gw_srv = tokio::spawn(async move {
        // Session 1
        let (mut tcp1, _) = gw_listener.accept().await.expect("accept session 1");
        let (gw_side, mut client_side) = tokio::io::duplex(64 * 1024);
        let bridge = tokio::spawn(async move {
            let _ = tokio::io::copy_bidirectional(&mut tcp1, &mut client_side).await;
        });
        hub_accept
            .accept_mtls_connection(&acceptor, gw_side)
            .await
            .expect("session 1 mTLS accept");

        // Wait until test triggers transient gateway drop.
        let _ = drop_session_rx.await;
        bridge.abort();
        let _ = bridge.await;

        // Session 2 on the same bound loopback port.
        let (tcp2, _) = gw_listener.accept().await.expect("accept session 2");
        hub_accept
            .accept_mtls_connection(&acceptor, tcp2)
            .await
            .expect("session 2 mTLS accept");
        let _ = second_accepted_tx.send(());
    });

    let cfg = pki
        .node_config(
            gw_addr,
            &cert_a,
            "ntok_reconnect_e2e",
            vec![
                LocalBackendConfig::parse(
                    LocalBackendKind::Ollama,
                    &format!("http://127.0.0.1:{}", ollama_addr.port()),
                )
                .expect("ollama backend"),
            ],
            vec![ollama_spec("local/qwen3-coder:32b")],
        )
        .with_reconnect_bounds(25, 200)
        .expect("reconnect bounds");

    let client = NodeTunnelClient::new(cfg).expect("node client");
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let node_task = tokio::spawn(async move { client.run_with_reconnect(shutdown_rx).await });

    // Confirm initial session is online and models are registered.
    wait_for_node_models(&hub, tenant_a, node_a, 1).await;

    // Trigger transient drop of active TCP/WSS session.
    let drop_at = Instant::now();
    let _ = drop_session_tx.send(());

    // Node must reconnect within < 2s (well under the 5s acceptance budget) and re-register models.
    tokio::time::timeout(Duration::from_secs(2), second_accepted_rx)
        .await
        .expect("node must reconnect within 2s")
        .expect("second session accepted");
    wait_for_node_models(&hub, tenant_a, node_a, 1).await;
    assert!(
        drop_at.elapsed() < Duration::from_secs(2),
        "reconnect + re-registration exceeded 2s budget: {:?}",
        drop_at.elapsed()
    );

    // Complete a fresh streaming inference request over the recovered session.
    let http_auth = make_http_auth();
    let req = Request::builder()
        .header("authorization", "Bearer krm_tenant_a_key")
        .body(())
        .expect("req");
    let (_abort_h, abort_s) = abort_channel();
    let mut handle = hub
        .dispatch_http_stream(
            &http_auth,
            &req,
            "local/qwen3-coder:32b",
            Dialect::Ollama,
            b"{\"model\":\"local/qwen3-coder:32b\",\"stream\":true,\"messages\":[]}".to_vec(),
            None,
            abort_s,
        )
        .await
        .expect("dispatch after reconnect");
    assert_eq!(handle.node_id(), node_a);

    let mut received = Vec::new();
    while let Some(res) = tokio::time::timeout(Duration::from_secs(3), handle.next_chunk())
        .await
        .expect("chunk timeout")
    {
        received.extend_from_slice(&res.expect("chunk ok"));
    }
    let body = std::str::from_utf8(&received).expect("utf-8 ndjson");
    assert!(body.contains("Hello "), "{body}");
    assert!(body.contains("from local GPU"), "{body}");
    assert_eq!(ollama_hits.load(Ordering::SeqCst), 1);

    let _ = shutdown_tx.send(true);
    let exit = tokio::time::timeout(Duration::from_secs(3), node_task)
        .await
        .expect("node exit timeout")
        .expect("node join")
        .expect("node ok");
    assert_eq!(exit, NodeExitReason::Shutdown);

    gw_srv.await.expect("gw join");
    ollama_srv.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn prefix_affinity_pins_same_prefix_across_two_tenant_local_nodes() {
    let pki = EphemeralPki::generate();
    let cert_1 = pki.issue_client("node-aff-1.local");
    let cert_2 = pki.issue_client("node-aff-2.local");
    let tenant_a = uuid(0xA1);
    let node_1 = uuid(0x6001);
    let node_2 = uuid(0x6002);

    let mut node_auth = make_node_auth();
    register_node_cred(
        &mut node_auth,
        "ntok_aff_node_1",
        node_1,
        tenant_a,
        &cert_1,
        BASE_NOW_MS - 1_000,
        BASE_NOW_MS + TOKEN_TTL_MS,
        vec![String::from("local/vllm-deepseek")],
    );
    register_node_cred(
        &mut node_auth,
        "ntok_aff_node_2",
        node_2,
        tenant_a,
        &cert_2,
        BASE_NOW_MS - 1_000,
        BASE_NOW_MS + TOKEN_TTL_MS,
        vec![String::from("local/vllm-deepseek")],
    );

    let hub = NodeTunnelHub::new(
        Arc::new(RwLock::new(node_auth)),
        PrefixAffinityKey::new([0x66; 32]),
    )
    .with_clock(Arc::new(|| BASE_NOW_MS));

    let hits_1 = Arc::new(AtomicUsize::new(0));
    let hits_2 = Arc::new(AtomicUsize::new(0));
    let (vllm_1_addr, vllm_1_srv) = spawn_mock_vllm_server(
        b"data: {\"choices\":[{\"delta\":{\"content\":\"from-node-1\"}}]}\n\ndata: [DONE]\n\n"
            .to_vec(),
        Arc::clone(&hits_1),
        Arc::new(Mutex::new(Vec::new())),
    )
    .await;
    let (vllm_2_addr, vllm_2_srv) = spawn_mock_vllm_server(
        b"data: {\"choices\":[{\"delta\":{\"content\":\"from-node-2\"}}]}\n\ndata: [DONE]\n\n"
            .to_vec(),
        Arc::clone(&hits_2),
        Arc::new(Mutex::new(Vec::new())),
    )
    .await;

    let gw_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind gw");
    let gw_addr = gw_listener.local_addr().expect("gw addr");
    let gw_srv = spawn_gateway_accept_loop(gw_listener, pki.mtls_acceptor(), hub.clone(), None);

    let cfg_1 = pki
        .node_config(
            gw_addr,
            &cert_1,
            "ntok_aff_node_1",
            vec![
                LocalBackendConfig::parse(
                    LocalBackendKind::OpenAiCompatible,
                    &format!("http://127.0.0.1:{}", vllm_1_addr.port()),
                )
                .expect("vllm 1"),
            ],
            vec![openai_spec("local/vllm-deepseek")],
        )
        .with_reconnect_bounds(20, 100)
        .expect("bounds");
    let cfg_2 = pki
        .node_config(
            gw_addr,
            &cert_2,
            "ntok_aff_node_2",
            vec![
                LocalBackendConfig::parse(
                    LocalBackendKind::OpenAiCompatible,
                    &format!("http://127.0.0.1:{}", vllm_2_addr.port()),
                )
                .expect("vllm 2"),
            ],
            vec![openai_spec("local/vllm-deepseek")],
        )
        .with_reconnect_bounds(20, 100)
        .expect("bounds");

    let client_1 = NodeTunnelClient::new(cfg_1).expect("client 1");
    let client_2 = NodeTunnelClient::new(cfg_2).expect("client 2");
    let (shutdown_tx, shutdown_rx_1) = watch::channel(false);
    let shutdown_rx_2 = shutdown_tx.subscribe();
    let task_1 = tokio::spawn(async move { client_1.run_with_reconnect(shutdown_rx_1).await });
    let task_2 = tokio::spawn(async move { client_2.run_with_reconnect(shutdown_rx_2).await });

    wait_for_node_models(&hub, tenant_a, node_1, 1).await;
    wait_for_node_models(&hub, tenant_a, node_2, 1).await;

    let http_auth = make_http_auth();
    let req = Request::builder()
        .header("authorization", "Bearer krm_tenant_a_key")
        .body(())
        .expect("req");

    let prefix = b"system:kairem-kv-cache-anchor\nuser:stable-prefix-42";
    let mut pinned: Option<Uuid> = None;
    for _ in 0..8 {
        let (_ah, asig) = abort_channel();
        let mut handle = hub
            .dispatch_http_stream(
                &http_auth,
                &req,
                "local/vllm-deepseek",
                Dialect::OpenAi,
                b"{\"model\":\"local/vllm-deepseek\",\"stream\":true,\"messages\":[]}".to_vec(),
                Some(prefix),
                asig,
            )
            .await
            .expect("dispatch affinity stream");
        let chosen = handle.node_id();
        assert!(chosen == node_1 || chosen == node_2);
        match pinned {
            None => pinned = Some(chosen),
            Some(first) => assert_eq!(
                chosen, first,
                "identical normalized_prefix must consistently pin to the same node"
            ),
        }
        while let Some(res) = tokio::time::timeout(Duration::from_secs(3), handle.next_chunk())
            .await
            .expect("chunk timeout")
        {
            let _ = res.expect("chunk ok");
        }
    }

    let pinned_node = pinned.expect("pinned node");
    if pinned_node == node_1 {
        assert_eq!(hits_1.load(Ordering::SeqCst), 8);
        assert_eq!(hits_2.load(Ordering::SeqCst), 0);
    } else {
        assert_eq!(hits_2.load(Ordering::SeqCst), 8);
        assert_eq!(hits_1.load(Ordering::SeqCst), 0);
    }

    // Also verify distinct prefixes distribute across both nodes deterministically.
    let mut first_seen: HashMap<Vec<u8>, Uuid> = HashMap::new();
    let mut distinct_nodes = HashSet::new();
    for idx in 0..16u32 {
        let p = format!("distinct-prefix-{idx}").into_bytes();
        let (_ah, asig) = abort_channel();
        let mut handle = hub
            .dispatch_http_stream(
                &http_auth,
                &req,
                "local/vllm-deepseek",
                Dialect::OpenAi,
                b"{\"model\":\"local/vllm-deepseek\",\"stream\":true,\"messages\":[]}".to_vec(),
                Some(&p),
                asig,
            )
            .await
            .expect("dispatch probe");
        let chosen = handle.node_id();
        distinct_nodes.insert(chosen);
        first_seen.insert(p, chosen);
        while let Some(res) = tokio::time::timeout(Duration::from_secs(3), handle.next_chunk())
            .await
            .expect("chunk timeout")
        {
            let _ = res.expect("chunk ok");
        }
    }
    assert_eq!(
        distinct_nodes.len(),
        2,
        "both tenant local nodes should receive traffic across distinct prefixes"
    );
    for (p, expected) in first_seen {
        let (_ah, asig) = abort_channel();
        let mut handle = hub
            .dispatch_http_stream(
                &http_auth,
                &req,
                "local/vllm-deepseek",
                Dialect::OpenAi,
                b"{\"model\":\"local/vllm-deepseek\",\"stream\":true,\"messages\":[]}".to_vec(),
                Some(&p),
                asig,
            )
            .await
            .expect("dispatch repeat");
        assert_eq!(handle.node_id(), expected);
        while let Some(res) = tokio::time::timeout(Duration::from_secs(3), handle.next_chunk())
            .await
            .expect("chunk timeout")
        {
            let _ = res.expect("chunk ok");
        }
    }

    let _ = shutdown_tx.send(true);
    let e1 = tokio::time::timeout(Duration::from_secs(3), task_1)
        .await
        .expect("task 1 timeout")
        .expect("task 1 join")
        .expect("task 1 ok");
    let e2 = tokio::time::timeout(Duration::from_secs(3), task_2)
        .await
        .expect("task 2 timeout")
        .expect("task 2 join")
        .expect("task 2 ok");
    assert_eq!(e1, NodeExitReason::Shutdown);
    assert_eq!(e2, NodeExitReason::Shutdown);

    gw_srv.abort();
    vllm_1_srv.abort();
    vllm_2_srv.abort();
}

fn collect_rs_files(dir: &Path, out: &mut Vec<std::path::PathBuf>) {
    for entry in fs::read_dir(dir).expect("read kairem-node src dir") {
        let path = entry.expect("dir entry").path();
        if path.is_dir() {
            collect_rs_files(&path, out);
        } else if path.extension().and_then(|ext| ext.to_str()) == Some("rs") {
            out.push(path);
        }
    }
}

#[test]
fn least_privilege_outbound_only_loopback_guard_and_secret_redaction_i01_i02_i11() {
    // 1. GatewayEndpointConfig strictly enforces wss:// and rejects plaintext ws://.
    assert_eq!(
        GatewayEndpointConfig::parse("ws://gateway.kairem.local/v1/node/tunnel", None),
        Err(ConfigError::InvalidGatewayUrl)
    );
    assert_eq!(
        GatewayEndpointConfig::parse("http://gateway.kairem.local/v1/node/tunnel", None),
        Err(ConfigError::InvalidGatewayUrl)
    );
    assert_eq!(
        GatewayEndpointConfig::parse("wss://user:pass@gateway.kairem.local/v1/node/tunnel", None),
        Err(ConfigError::InvalidGatewayUrl)
    );
    assert!(
        GatewayEndpointConfig::parse("wss://gateway.kairem.local/v1/node/tunnel", None).is_ok()
    );

    // 2. LocalBackendConfig strictly enforces http:// loopback only (blocks TLS, metadata, RFC1918).
    assert_eq!(
        LocalBackendConfig::parse(LocalBackendKind::Ollama, "https://127.0.0.1:11434"),
        Err(ConfigError::InvalidBackendUrl)
    );
    assert_eq!(
        LocalBackendConfig::parse(LocalBackendKind::Ollama, "http://169.254.169.254:80"),
        Err(ConfigError::NonLoopbackBackend)
    );
    assert_eq!(
        LocalBackendConfig::parse(LocalBackendKind::Ollama, "http://10.0.0.5:11434"),
        Err(ConfigError::NonLoopbackBackend)
    );
    assert!(LocalBackendConfig::parse(LocalBackendKind::Ollama, "http://127.0.0.1:11434").is_ok());
    assert!(
        LocalBackendConfig::parse(LocalBackendKind::OpenAiCompatible, "http://[::1]:8000").is_ok()
    );

    // 3. NodeConfig Debug output strictly redacts node_token and private key bytes (I-02).
    let pki = EphemeralPki::generate();
    let client_cert = pki.issue_client("redaction-check.local");
    let secret_token = "ntok_top_secret_sentinel_987654321";
    let key_sentinel = format!("{:?}", &client_cert.key_der[..16]);

    let cfg = pki.node_config(
        SocketAddr::from(([127, 0, 0, 1], 8443)),
        &client_cert,
        secret_token,
        vec![
            LocalBackendConfig::parse(LocalBackendKind::Ollama, "http://127.0.0.1:11434")
                .expect("loopback ollama"),
        ],
        vec![ollama_spec("local/qwen3-coder:32b")],
    );
    let cfg_debug = format!("{cfg:?}");
    assert!(
        !cfg_debug.contains(secret_token),
        "NodeConfig Debug must never leak node_token"
    );
    assert!(
        !cfg_debug.contains(&key_sentinel),
        "NodeConfig Debug must never leak private key bytes"
    );
    assert!(
        cfg_debug.contains("node_token: \"[REDACTED]\""),
        "NodeConfig Debug must explicitly redact node_token: {cfg_debug}"
    );
    assert!(
        cfg_debug.contains("client_key_der: \"[REDACTED]\""),
        "NodeConfig Debug must explicitly redact client_key_der: {cfg_debug}"
    );

    let client = NodeTunnelClient::new(cfg).expect("client");
    let client_debug = format!("{client:?}");
    assert!(!client_debug.contains(secret_token));
    assert!(!client_debug.contains(&key_sentinel));

    // 4. Static outbound-only guard: zero inbound listening sockets in kairem-node/src (I-11).
    let node_src_dir = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("crates")
        .join("kairem-node")
        .join("src");
    let mut rs_files = Vec::new();
    collect_rs_files(&node_src_dir, &mut rs_files);
    assert!(
        rs_files.len() >= 5,
        "expected at least 5 source files in kairem-node/src, found {}",
        rs_files.len()
    );

    let udp_bind = format!("{}{}", "UdpSocket", "::bind");
    for path in rs_files {
        let content = fs::read_to_string(&path).expect("read kairem-node source");
        assert!(
            !content.contains("TcpListener"),
            "I-11 violation: TcpListener found in {}",
            path.display()
        );
        assert!(
            !content.contains(&udp_bind) && !content.contains("UdpSocket"),
            "I-11 violation: UdpSocket usage found in {}",
            path.display()
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn idle_node_survives_via_hub_heartbeat_and_active_credential_expiry_evicts_node() {
    let pki = EphemeralPki::generate();
    let cert_a = pki.issue_client("node-heartbeat-expiry.local");
    let tenant_a = uuid(0xA1);
    let node_a = uuid(0x7001);
    let cred = "ntok_hb_exp";
    let expires_at_ms = BASE_NOW_MS + 60_000;

    let mut node_auth = make_node_auth();
    register_node_cred(
        &mut node_auth,
        cred,
        node_a,
        tenant_a,
        &cert_a,
        BASE_NOW_MS - 1_000,
        expires_at_ms,
        vec![String::from("local/vllm-deepseek")],
    );

    let virtual_clock = Arc::new(AtomicU64::new(BASE_NOW_MS));
    let clock_ref = Arc::clone(&virtual_clock);
    let hub = NodeTunnelHub::with_config(
        Arc::new(RwLock::new(node_auth)),
        PrefixAffinityKey::new([0x77; 32]),
        NodeTunnelHubConfig {
            heartbeat_interval_ms: 40,
            idle_timeout_ms: Some(160),
            expiry_check_cap_ms: Some(25),
            ..NodeTunnelHubConfig::default()
        },
    )
    .with_clock(Arc::new(move || clock_ref.load(Ordering::SeqCst)));

    let vllm_sse = b"data: {\"id\":\"chatcmpl-hb\",\"object\":\"chat.completion.chunk\",\"choices\":[{\"index\":0,\"delta\":{\"content\":\"alive-after-idle\"},\"finish_reason\":null}]}\n\ndata: [DONE]\n\n".to_vec();
    let vllm_hits = Arc::new(AtomicUsize::new(0));
    let (vllm_addr, vllm_srv) = spawn_mock_vllm_server(
        vllm_sse.clone(),
        Arc::clone(&vllm_hits),
        Arc::new(Mutex::new(Vec::new())),
    )
    .await;

    let gw_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind gw");
    let gw_addr = gw_listener.local_addr().expect("gw addr");
    let gw_srv = spawn_gateway_accept_loop(gw_listener, pki.mtls_acceptor(), hub.clone(), None);

    let cfg = pki
        .node_config(
            gw_addr,
            &cert_a,
            cred,
            vec![
                LocalBackendConfig::parse(
                    LocalBackendKind::OpenAiCompatible,
                    &format!("http://127.0.0.1:{}", vllm_addr.port()),
                )
                .expect("vllm backend"),
            ],
            vec![openai_spec("local/vllm-deepseek")],
        )
        .with_heartbeat_timeout_ms(120)
        .expect("heartbeat timeout")
        .with_reconnect_bounds(20, 100)
        .expect("reconnect bounds");

    let client = NodeTunnelClient::new(cfg).expect("node client");
    let (_shutdown_tx, shutdown_rx) = watch::channel(false);
    let node_task = tokio::spawn(async move { client.run_with_reconnect(shutdown_rx).await });

    wait_for_node_models(&hub, tenant_a, node_a, 1).await;

    // Stay completely idle for 250ms (> 2x node heartbeat_timeout_ms=120ms, > hub idle_timeout_ms=160ms).
    tokio::time::sleep(Duration::from_millis(250)).await;
    assert_eq!(
        hub.active_nodes_for_tenant(tenant_a).len(),
        1,
        "bidirectional hub Heartbeat -> node HeartbeatAck must keep idle session alive"
    );

    // Verify the idle node still serves inference cleanly.
    let http_auth = make_http_auth();
    let req = Request::builder()
        .header("authorization", "Bearer krm_tenant_a_key")
        .body(())
        .expect("req");
    let (_abort_h, abort_s) = abort_channel();
    let mut handle = hub
        .dispatch_http_stream(
            &http_auth,
            &req,
            "local/vllm-deepseek",
            Dialect::OpenAi,
            b"{\"model\":\"local/vllm-deepseek\",\"stream\":true,\"messages\":[]}".to_vec(),
            None,
            abort_s,
        )
        .await
        .expect("dispatch after idle period");
    assert_eq!(handle.node_id(), node_a);

    let mut wire = Vec::new();
    while let Some(res) = tokio::time::timeout(Duration::from_secs(3), handle.next_chunk())
        .await
        .expect("chunk timeout")
    {
        wire.extend_from_slice(&res.expect("chunk ok"));
    }
    assert_eq!(wire, vllm_sse);
    assert_eq!(vllm_hits.load(Ordering::SeqCst), 1);

    // Advance virtual clock past credential expires_at_ms -> active session must be evicted and revoked.
    virtual_clock.store(expires_at_ms + 1, Ordering::SeqCst);

    let mut evicted = false;
    for _ in 0..200 {
        if hub.active_nodes_for_tenant(tenant_a).is_empty() {
            evicted = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(
        evicted,
        "hub must evict active node session once credential expires"
    );

    let exit = tokio::time::timeout(Duration::from_secs(3), node_task)
        .await
        .expect("node expiry exit timeout")
        .expect("node join")
        .expect("node ok");
    assert_eq!(
        exit,
        NodeExitReason::Revoked {
            reason: String::from("credential expired"),
        }
    );

    gw_srv.abort();
    vllm_srv.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn payload_model_mismatch_and_duplicate_key_smuggling_rejected_without_touching_local_gpu() {
    let pki = EphemeralPki::generate();
    let cert_a = pki.issue_client("node-model-authz.local");
    let tenant_a = uuid(0xA1);
    let node_a = uuid(0x7002);

    let mut node_auth = make_node_auth();
    register_node_cred(
        &mut node_auth,
        "ntok_model_authz_e2e",
        node_a,
        tenant_a,
        &cert_a,
        BASE_NOW_MS - 1_000,
        BASE_NOW_MS + TOKEN_TTL_MS,
        vec![String::from("local/vllm-deepseek")],
    );

    let hub = NodeTunnelHub::new(
        Arc::new(RwLock::new(node_auth)),
        PrefixAffinityKey::new([0x78; 32]),
    )
    .with_clock(Arc::new(|| BASE_NOW_MS));

    let vllm_sse = b"data: {\"id\":\"chatcmpl-authz\",\"choices\":[{\"index\":0,\"delta\":{\"content\":\"authorized\"},\"finish_reason\":null}]}\n\ndata: [DONE]\n\n".to_vec();
    let vllm_hits = Arc::new(AtomicUsize::new(0));
    let (vllm_addr, vllm_srv) = spawn_mock_vllm_server(
        vllm_sse.clone(),
        Arc::clone(&vllm_hits),
        Arc::new(Mutex::new(Vec::new())),
    )
    .await;

    let gw_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind gw");
    let gw_addr = gw_listener.local_addr().expect("gw addr");
    let gw_srv = spawn_gateway_accept_loop(gw_listener, pki.mtls_acceptor(), hub.clone(), None);

    let cfg = pki
        .node_config(
            gw_addr,
            &cert_a,
            "ntok_model_authz_e2e",
            vec![
                LocalBackendConfig::parse(
                    LocalBackendKind::OpenAiCompatible,
                    &format!("http://127.0.0.1:{}", vllm_addr.port()),
                )
                .expect("vllm backend"),
            ],
            vec![openai_spec("local/vllm-deepseek")],
        )
        .with_reconnect_bounds(20, 100)
        .expect("reconnect bounds");

    let client = NodeTunnelClient::new(cfg).expect("node client");
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let node_task = tokio::spawn(async move { client.run_with_reconnect(shutdown_rx).await });

    wait_for_node_models(&hub, tenant_a, node_a, 1).await;

    let http_auth = make_http_auth();
    let req = Request::builder()
        .header("authorization", "Bearer krm_tenant_a_key")
        .body(())
        .expect("req");

    // (a) Mismatched payload model under authorized route -> fail closed with ModelMismatch, 0 GPU hits.
    let (_ah1, asig1) = abort_channel();
    let err_mismatch = hub
        .dispatch_http_stream(
            &http_auth,
            &req,
            "local/vllm-deepseek",
            Dialect::OpenAi,
            b"{\"model\":\"local/unauthorized-secret\",\"stream\":true,\"messages\":[]}".to_vec(),
            None,
            asig1,
        )
        .await
        .expect_err("mismatched payload model must fail closed");
    assert_eq!(err_mismatch, TunnelHubError::ModelMismatch);
    assert_eq!(vllm_hits.load(Ordering::SeqCst), 0);

    // (b) Duplicate-key JSON smuggling -> fail closed with ModelMismatch, 0 GPU hits.
    let (_ah2, asig2) = abort_channel();
    let err_smuggle = hub
        .dispatch_http_stream(
            &http_auth,
            &req,
            "local/vllm-deepseek",
            Dialect::OpenAi,
            b"{\"model\":\"local/vllm-deepseek\",\"model\":\"local/unauthorized-secret\",\"stream\":true,\"messages\":[]}".to_vec(),
            None,
            asig2,
        )
        .await
        .expect_err("duplicate-key model smuggling must fail closed");
    assert_eq!(err_smuggle, TunnelHubError::ModelMismatch);
    assert_eq!(vllm_hits.load(Ordering::SeqCst), 0);

    // (c) Subsequent valid request with matching payload model succeeds and hits local GPU once.
    let (_ah3, asig3) = abort_channel();
    let mut handle = hub
        .dispatch_http_stream(
            &http_auth,
            &req,
            "local/vllm-deepseek",
            Dialect::OpenAi,
            b"{\"model\":\"local/vllm-deepseek\",\"stream\":true,\"messages\":[]}".to_vec(),
            None,
            asig3,
        )
        .await
        .expect("valid matching model must succeed");
    let mut wire = Vec::new();
    while let Some(res) = tokio::time::timeout(Duration::from_secs(3), handle.next_chunk())
        .await
        .expect("chunk timeout")
    {
        wire.extend_from_slice(&res.expect("chunk ok"));
    }
    assert_eq!(wire, vllm_sse);
    assert_eq!(vllm_hits.load(Ordering::SeqCst), 1);

    let _ = shutdown_tx.send(true);
    let exit = tokio::time::timeout(Duration::from_secs(3), node_task)
        .await
        .expect("node exit timeout")
        .expect("node join")
        .expect("node ok");
    assert_eq!(exit, NodeExitReason::Shutdown);

    gw_srv.abort();
    vllm_srv.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn hung_local_gpu_hits_bridge_timeout_and_frees_capacity() {
    let pki = EphemeralPki::generate();
    let cert_a = pki.issue_client("node-bridge-timeout.local");
    let tenant_a = uuid(0xA1);
    let node_a = uuid(0x7003);

    let mut node_auth = make_node_auth();
    register_node_cred(
        &mut node_auth,
        "ntok_bridge_timeout_e2e",
        node_a,
        tenant_a,
        &cert_a,
        BASE_NOW_MS - 1_000,
        BASE_NOW_MS + TOKEN_TTL_MS,
        vec![String::from("local/vllm-deepseek")],
    );

    let hub = NodeTunnelHub::new(
        Arc::new(RwLock::new(node_auth)),
        PrefixAffinityKey::new([0x79; 32]),
    )
    .with_clock(Arc::new(|| BASE_NOW_MS));

    let ok_sse = b"data: {\"id\":\"chatcmpl-recovered\",\"object\":\"chat.completion.chunk\",\"choices\":[{\"index\":0,\"delta\":{\"content\":\"capacity-freed\"},\"finish_reason\":null}]}\n\ndata: [DONE]\n\n".to_vec();
    let gpu_calls = Arc::new(AtomicUsize::new(0));
    let gpu_listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind hang-then-ok gpu");
    let gpu_addr = gpu_listener.local_addr().expect("gpu addr");
    let gpu_calls_srv = Arc::clone(&gpu_calls);
    let ok_sse_srv = ok_sse.clone();
    let gpu_srv = tokio::spawn(async move {
        while let Ok((mut sock, _)) = gpu_listener.accept().await {
            let calls = Arc::clone(&gpu_calls_srv);
            let sse = ok_sse_srv.clone();
            tokio::spawn(async move {
                let Some((_req_line, _body)) = read_http_request(&mut sock).await else {
                    return;
                };
                let idx = calls.fetch_add(1, Ordering::SeqCst);
                if idx == 0 {
                    // Hang without sending HTTP response headers until the client drops the socket.
                    let mut drain = [0u8; 64];
                    let _ =
                        tokio::time::timeout(Duration::from_secs(5), sock.read(&mut drain)).await;
                    return;
                }
                let head = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Length: {}\r\n\r\n",
                    sse.len()
                );
                let _ = sock.write_all(head.as_bytes()).await;
                let _ = sock.write_all(&sse).await;
                let _ = sock.flush().await;
            });
        }
    });

    let gw_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind gw");
    let gw_addr = gw_listener.local_addr().expect("gw addr");
    let gw_srv = spawn_gateway_accept_loop(gw_listener, pki.mtls_acceptor(), hub.clone(), None);

    let cfg = pki
        .node_config(
            gw_addr,
            &cert_a,
            "ntok_bridge_timeout_e2e",
            vec![
                LocalBackendConfig::parse(
                    LocalBackendKind::OpenAiCompatible,
                    &format!("http://127.0.0.1:{}", gpu_addr.port()),
                )
                .expect("vllm backend"),
            ],
            vec![openai_spec("local/vllm-deepseek")],
        )
        .with_max_concurrent_streams(1)
        .expect("max concurrent streams")
        .with_bridge_timeouts(LocalBridgeTimeouts {
            connect_ms: 500,
            response_headers_ms: 80,
            chunk_idle_ms: 80,
            total_stream_ms: 150,
        })
        .expect("bridge timeouts")
        .with_reconnect_bounds(20, 100)
        .expect("reconnect bounds");

    let client = NodeTunnelClient::new(cfg).expect("node client");
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let node_task = tokio::spawn(async move { client.run_with_reconnect(shutdown_rx).await });

    wait_for_node_models(&hub, tenant_a, node_a, 1).await;

    let http_auth = make_http_auth();
    let req = Request::builder()
        .header("authorization", "Bearer krm_tenant_a_key")
        .body(())
        .expect("req");

    // Request 1: hits hung local GPU -> bridge header timeout aborts cleanly with 504 StreamFailed.
    let (_ah1, asig1) = abort_channel();
    let mut handle1 = hub
        .dispatch_http_stream(
            &http_auth,
            &req,
            "local/vllm-deepseek",
            Dialect::OpenAi,
            b"{\"model\":\"local/vllm-deepseek\",\"stream\":true,\"messages\":[]}".to_vec(),
            None,
            asig1,
        )
        .await
        .expect("dispatch request 1");

    let first_outcome = tokio::time::timeout(Duration::from_secs(2), handle1.next_chunk())
        .await
        .expect("request 1 must time out cleanly instead of hanging");
    assert!(
        matches!(
            first_outcome,
            Some(Err(TunnelHubError::StreamFailed { status: 504, .. }))
        ),
        "expected StreamFailed(504) from local bridge timeout, got {first_outcome:?}"
    );
    drop(handle1);

    // Request 2: immediately dispatched -> succeeds, proving the single capacity slot was freed.
    let (_ah2, asig2) = abort_channel();
    let mut handle2 = hub
        .dispatch_http_stream(
            &http_auth,
            &req,
            "local/vllm-deepseek",
            Dialect::OpenAi,
            b"{\"model\":\"local/vllm-deepseek\",\"stream\":true,\"messages\":[]}".to_vec(),
            None,
            asig2,
        )
        .await
        .expect("dispatch request 2 immediately after timeout");

    let mut wire = Vec::new();
    while let Some(res) = tokio::time::timeout(Duration::from_secs(3), handle2.next_chunk())
        .await
        .expect("request 2 chunk timeout")
    {
        wire.extend_from_slice(&res.expect("request 2 chunk ok"));
    }
    assert_eq!(wire, ok_sse);
    assert_eq!(gpu_calls.load(Ordering::SeqCst), 2);

    let _ = shutdown_tx.send(true);
    let exit = tokio::time::timeout(Duration::from_secs(3), node_task)
        .await
        .expect("node exit timeout")
        .expect("node join")
        .expect("node ok");
    assert_eq!(exit, NodeExitReason::Shutdown);

    gw_srv.abort();
    gpu_srv.abort();
}
