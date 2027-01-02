//! Offline real-mTLS loopback integration tests for `kairem-gateway::tunnel` (ADR-007, I-01..I-03, I-05, I-08).

#![forbid(unsafe_code)]

use std::collections::HashSet;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

use futures_util::{SinkExt, StreamExt};
use http::Request;
use kairem_gateway::abort::abort_channel;
use kairem_gateway::pipeline::codec_for;
use kairem_gateway::tunnel::{
    NodeTunnelHub, NodeTunnelHubConfig, TunnelHubError, build_mtls_server_config,
};
use kairem_ir::tunnel::{LocalBackendKind, LocalModelSpec, MAX_TUNNEL_FRAME_BYTES, TunnelFrame};
use kairem_ir::{Dialect, FinishReason, ProtocolCodec, StreamEvent};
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
use rustls::{ClientConfig, RootCertStore};
use rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::{TlsAcceptor, TlsConnector};
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::{Error as WsError, Message};

const BASE_NOW_MS: u64 = 1_750_000_000_000;
const TOKEN_TTL_MS: u64 = 3_600_000;

struct TestPki {
    ca_cert: Certificate,
    ca_key: KeyPair,
    ca_der: CertificateDer<'static>,
    server_der: CertificateDer<'static>,
    server_key: PrivateKeyDer<'static>,
}

struct ClientCertBundle {
    cert_der: CertificateDer<'static>,
    key_der: PrivateKeyDer<'static>,
    fingerprint: ClientCertFingerprint,
}

impl TestPki {
    fn generate() -> Self {
        let mut ca_params = CertificateParams::new(Vec::<String>::new()).expect("ca params");
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        let ca_key = KeyPair::generate().expect("ca key");
        let ca_cert = ca_params.self_signed(&ca_key).expect("self-sign ca");

        let mut server_params =
            CertificateParams::new(vec![String::from("localhost")]).expect("server params");
        server_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        let server_key = KeyPair::generate().expect("server key");
        let server_cert = server_params
            .signed_by(&server_key, &ca_cert, &ca_key)
            .expect("sign server cert");

        let ca_der = CertificateDer::from(ca_cert.der().to_vec());
        let server_der = CertificateDer::from(server_cert.der().to_vec());
        let server_key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(server_key.serialize_der()));

        Self {
            ca_cert,
            ca_key,
            ca_der,
            server_der,
            server_key,
        }
    }

    fn issue_client(&self, cn: &str) -> ClientCertBundle {
        let mut params = CertificateParams::new(vec![cn.to_owned()]).expect("client params");
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
        let key = KeyPair::generate().expect("client key");
        let cert = params
            .signed_by(&key, &self.ca_cert, &self.ca_key)
            .expect("sign client cert");
        let cert_der = CertificateDer::from(cert.der().to_vec());
        let fingerprint = ClientCertFingerprint::from_der(cert_der.as_ref()).expect("cert fp");
        let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der()));
        ClientCertBundle {
            cert_der,
            key_der,
            fingerprint,
        }
    }

    fn acceptor(&self) -> TlsAcceptor {
        let cfg = build_mtls_server_config(
            vec![self.server_der.clone()],
            self.server_key.clone_key(),
            vec![self.ca_der.clone()],
        )
        .expect("valid mTLS server config");
        TlsAcceptor::from(cfg)
    }

    fn client_connector(&self, bundle: Option<&ClientCertBundle>) -> TlsConnector {
        #[allow(deprecated)]
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let mut roots = RootCertStore::empty();
        roots.add(self.ca_der.clone()).expect("add ca root");
        let builder = ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .expect("protocol versions")
            .with_root_certificates(roots);
        let cfg = match bundle {
            Some(client) => builder
                .with_client_auth_cert(vec![client.cert_der.clone()], client.key_der.clone_key())
                .expect("client auth cert"),
            None => builder.with_no_client_auth(),
        };
        TlsConnector::from(Arc::new(cfg))
    }
}

fn uuid(n: u128) -> Uuid {
    Uuid::from_u128(n)
}

fn pepper(seed: u8) -> Zeroizing<[u8; 32]> {
    let mut b = [0u8; 32];
    b[0] = seed;
    b[31] = seed.wrapping_add(7);
    Zeroizing::new(b)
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
    cert: &ClientCertBundle,
    issued_at_ms: u64,
    expires_at_ms: u64,
    allowed_models: Vec<String>,
) {
    let digest = auth.digest(token.as_bytes());
    let scope = NodeScope::inference_only(allowed_models).expect("scope");
    let record = NodeCredentialRecord::new(
        digest,
        node_id,
        tenant_id,
        cert.fingerprint,
        issued_at_ms,
        expires_at_ms,
        scope,
    )
    .expect("valid credential record");
    auth.register(record).expect("register node cred");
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

type ClientWs = tokio_tungstenite::WebSocketStream<tokio_rustls::client::TlsStream<TcpStream>>;

async fn connect_ws_client(
    addr: SocketAddr,
    pki: &TestPki,
    cert: &ClientCertBundle,
    auth_header: Option<&str>,
    extra_headers: &[(&str, &str)],
) -> Result<ClientWs, WsError> {
    let tcp = TcpStream::connect(addr).await.expect("tcp connect");
    let connector = pki.client_connector(Some(cert));
    let server_name = ServerName::try_from("localhost").expect("server name");
    let tls = connector
        .connect(server_name, tcp)
        .await
        .expect("tls connect");

    let mut req = format!("wss://localhost:{}/v1/node/tunnel", addr.port())
        .into_client_request()
        .expect("ws client request");
    if let Some(auth) = auth_header {
        req.headers_mut()
            .insert("authorization", auth.parse().expect("auth header value"));
    }
    for (k, v) in extra_headers {
        let name: http::HeaderName = k.parse().expect("header name");
        let val: http::HeaderValue = v.parse().expect("header val");
        req.headers_mut().append(name, val);
    }

    let (ws, _resp) = tokio_tungstenite::client_async(req, tls).await?;
    Ok(ws)
}

async fn send_frame(ws: &mut ClientWs, frame: &TunnelFrame) {
    let bytes = frame.encode_bytes().expect("encode frame");
    ws.send(Message::Binary(bytes.into()))
        .await
        .expect("send ws frame");
}

async fn recv_frame(ws: &mut ClientWs) -> TunnelFrame {
    loop {
        let msg = tokio::time::timeout(Duration::from_secs(3), ws.next())
            .await
            .expect("recv frame timeout")
            .expect("ws stream open")
            .expect("ws ok");
        if let Message::Binary(bytes) = msg {
            return TunnelFrame::decode_bytes(bytes.as_slice()).expect("decode tunnel frame");
        }
    }
}

fn spawn_single_accept(
    listener: TcpListener,
    acceptor: TlsAcceptor,
    hub: NodeTunnelHub,
) -> tokio::task::JoinHandle<Result<kairem_security::node_auth::VerifiedNodeIdentity, TunnelHubError>>
{
    tokio::spawn(async move {
        let (stream, _) = listener.accept().await.expect("tcp accept");
        hub.accept_mtls_connection(&acceptor, stream).await
    })
}

async fn wait_for_node_models(hub: &NodeTunnelHub, tenant_id: Uuid, expected_node: Uuid) {
    for _ in 0..100 {
        let nodes = hub.active_nodes_for_tenant(tenant_id);
        if nodes
            .iter()
            .any(|(id, models)| *id == expected_node && !models.is_empty())
        {
            return;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    panic!("timed out waiting for node models to register");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn mtls_handshake_register_heartbeat_fast_path_and_cross_dialect_streaming() {
    let pki = TestPki::generate();
    let client_cert = pki.issue_client("node-alpha");
    let tenant_a = uuid(0xA1);
    let node_a = uuid(0x1001);

    let mut auth = make_node_auth();
    register_node_cred(
        &mut auth,
        "ntok_valid_alpha",
        node_a,
        tenant_a,
        &client_cert,
        BASE_NOW_MS - 1_000,
        BASE_NOW_MS + TOKEN_TTL_MS,
        vec![
            String::from("local/qwen3-coder:32b"),
            String::from("local/openai-vllm:8b"),
        ],
    );
    let hub = NodeTunnelHub::new(
        Arc::new(RwLock::new(auth)),
        PrefixAffinityKey::new([0x33; 32]),
    )
    .with_clock(Arc::new(|| BASE_NOW_MS))
    .with_heartbeat_interval_ms(12_345);

    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let accept_task = spawn_single_accept(listener, pki.acceptor(), hub.clone());

    let mut ws = connect_ws_client(
        addr,
        &pki,
        &client_cert,
        Some("Bearer ntok_valid_alpha"),
        &[],
    )
    .await
    .expect("mTLS + WSS connect succeeds");

    let identity = accept_task
        .await
        .expect("accept join")
        .expect("verified identity");
    assert_eq!(identity.node_id(), node_a);
    assert_eq!(identity.tenant_id(), tenant_a);

    // 1. RegisterModels -> Ack
    send_frame(
        &mut ws,
        &TunnelFrame::RegisterModels {
            models: vec![
                ollama_spec("local/qwen3-coder:32b"),
                openai_spec("local/openai-vllm:8b"),
            ],
        },
    )
    .await;
    match recv_frame(&mut ws).await {
        TunnelFrame::Ack {
            session_id,
            heartbeat_interval_ms,
            accepted_models,
        } => {
            assert!(!session_id.is_empty());
            assert_eq!(heartbeat_interval_ms, 12_345);
            assert_eq!(accepted_models, 2);
        }
        other => panic!("expected Ack, got {other:?}"),
    }

    // 2. Heartbeat -> HeartbeatAck
    send_frame(
        &mut ws,
        &TunnelFrame::Heartbeat {
            seq: 7,
            timestamp_ms: BASE_NOW_MS,
        },
    )
    .await;
    assert_eq!(
        recv_frame(&mut ws).await,
        TunnelFrame::HeartbeatAck { seq: 7 }
    );

    // 3. Same-dialect fast-path streaming (OpenAI ingress -> OpenAI-compatible local node):
    //    Send valid JSON with unknown vendor fields, non-canonical whitespace, and exact float
    //    formatting (`1.0000`) to prove ZERO DOM re-serialization / byte-exact passthrough (I-05).
    let raw_vendor_req =
        br#"{"x_vendor_cache":{"ephemeral":true},"temperature":1.0000,   "model":"local/openai-vllm:8b","x_raw_order":[1,  2,   3]}"#
            .to_vec();
    let raw_vendor_chunk = b"data: {raw-vendor-bytes \xff}\n\n".to_vec();

    let (_abort_h1, abort_s1) = abort_channel();
    let mut fast_handle = hub
        .dispatch_stream(
            tenant_a,
            "local/openai-vllm:8b",
            Dialect::OpenAi,
            raw_vendor_req.clone(),
            Some(b"prefix-fast"),
            abort_s1,
        )
        .await
        .expect("dispatch fast-path stream");
    assert_eq!(fast_handle.node_id(), node_a);

    let open1 = recv_frame(&mut ws).await;
    let req_id_1 = match open1 {
        TunnelFrame::StreamOpen {
            request_id,
            model_id,
            target_dialect,
            payload,
        } => {
            assert_eq!(model_id, "local/openai-vllm:8b");
            assert_eq!(target_dialect, Dialect::OpenAi);
            assert_eq!(payload, raw_vendor_req);
            request_id
        }
        other => panic!("expected StreamOpen, got {other:?}"),
    };
    assert_eq!(fast_handle.request_id(), req_id_1);

    send_frame(
        &mut ws,
        &TunnelFrame::StreamChunk {
            request_id: req_id_1.clone(),
            chunk: raw_vendor_chunk.clone(),
        },
    )
    .await;
    send_frame(
        &mut ws,
        &TunnelFrame::StreamEnd {
            request_id: req_id_1,
            usage: None,
        },
    )
    .await;

    let chunk = fast_handle
        .next_chunk()
        .await
        .expect("fast chunk")
        .expect("ok fast chunk");
    assert_eq!(chunk, raw_vendor_chunk);
    assert!(fast_handle.next_chunk().await.is_none());

    // 4. Cross-dialect streaming: Anthropic ingress -> Ollama NDJSON egress -> Anthropic SSE!
    let anthropic_req = br#"{
        "model": "local/qwen3-coder:32b",
        "max_tokens": 256,
        "stream": true,
        "messages": [{"role": "user", "content": "Say hello in Vietnamese"}]
    }"#
    .to_vec();

    let (_abort_h2, abort_s2) = abort_channel();
    let mut x_handle = hub
        .dispatch_stream(
            tenant_a,
            "local/qwen3-coder:32b",
            Dialect::Anthropic,
            anthropic_req,
            Some(b"prefix-cross"),
            abort_s2,
        )
        .await
        .expect("dispatch cross-dialect stream");

    let req_id_2 = match recv_frame(&mut ws).await {
        TunnelFrame::StreamOpen {
            request_id,
            model_id,
            target_dialect,
            payload,
        } => {
            assert_eq!(model_id, "local/qwen3-coder:32b");
            assert_eq!(target_dialect, Dialect::Ollama);
            // Verify the gateway translated Anthropic JSON into valid Ollama `/api/chat` request JSON.
            let decoded_req = codec_for(Dialect::Ollama)
                .decode_request(&payload)
                .expect("valid translated Ollama request");
            assert_eq!(decoded_req.model, "local/qwen3-coder:32b");
            assert!(decoded_req.stream);
            request_id
        }
        other => panic!("expected StreamOpen, got {other:?}"),
    };

    // Node emits Ollama NDJSON lines split across chunks (including multibyte UTF-8).
    let ollama_line_1 = "{\"model\":\"local/qwen3-coder:32b\",\"message\":{\"role\":\"assistant\",\"content\":\"Xin ch\u{00e0}o \u{1f30a}\"},\"done\":false}\n";
    let ollama_line_2 = "{\"model\":\"local/qwen3-coder:32b\",\"message\":{\"role\":\"assistant\",\"content\":\"\"},\"done\":true,\"done_reason\":\"stop\",\"prompt_eval_count\":11,\"eval_count\":4}\n";

    send_frame(
        &mut ws,
        &TunnelFrame::StreamChunk {
            request_id: req_id_2.clone(),
            chunk: ollama_line_1.as_bytes().to_vec(),
        },
    )
    .await;
    send_frame(
        &mut ws,
        &TunnelFrame::StreamChunk {
            request_id: req_id_2.clone(),
            chunk: ollama_line_2.as_bytes().to_vec(),
        },
    )
    .await;
    send_frame(
        &mut ws,
        &TunnelFrame::StreamEnd {
            request_id: req_id_2,
            usage: None,
        },
    )
    .await;

    let mut sse_wire = Vec::new();
    while let Some(res) = x_handle.next_chunk().await {
        sse_wire.extend_from_slice(&res.expect("translated Anthropic SSE chunk"));
    }

    let sse_text = std::str::from_utf8(&sse_wire).expect("valid UTF-8 Anthropic SSE");
    assert!(sse_text.contains("event: message_start"), "{sse_text}");
    assert!(
        sse_text.contains("event: content_block_delta"),
        "{sse_text}"
    );
    assert!(sse_text.contains("event: message_stop"), "{sse_text}");

    let mut decoder = SseDecoder::new();
    let mut events = Vec::new();
    for frame in decoder.feed(&sse_wire).expect("sse feed") {
        events.extend(
            codec_for(Dialect::Anthropic)
                .decode_stream_event(frame.event.as_deref(), frame.data.as_bytes())
                .expect("decode Anthropic SSE"),
        );
    }
    assert!(events.iter().any(
        |ev| matches!(ev, StreamEvent::TextDelta { text } if text == "Xin ch\u{00e0}o \u{1f30a}")
    ));
    assert!(events.iter().any(|ev| matches!(
        ev,
        StreamEvent::Done {
            finish_reason: FinishReason::Stop
        }
    )));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rejects_missing_cert_wrong_cert_expired_token_spoofed_tenant_and_unauthorized_model() {
    let pki = TestPki::generate();
    let cert_good = pki.issue_client("node-good");
    let cert_other = pki.issue_client("node-other");
    let tenant_real = uuid(0xA1);
    let tenant_spoof = uuid(0xBAD1);
    let node_good = uuid(0x2001);
    let node_expired = uuid(0x2002);

    let mut auth = make_node_auth();
    register_node_cred(
        &mut auth,
        "ntok_good_scoped",
        node_good,
        tenant_real,
        &cert_good,
        BASE_NOW_MS - 1_000,
        BASE_NOW_MS + TOKEN_TTL_MS,
        vec![String::from("local/allowed-only:7b")],
    );
    register_node_cred(
        &mut auth,
        "ntok_expired",
        node_expired,
        tenant_real,
        &cert_other,
        BASE_NOW_MS - 10_000,
        BASE_NOW_MS - 1,
        Vec::new(),
    );

    let hub = NodeTunnelHub::new(
        Arc::new(RwLock::new(auth)),
        PrefixAffinityKey::new([0x44; 32]),
    )
    .with_clock(Arc::new(|| BASE_NOW_MS));

    // (a) Missing client certificate fails at the mTLS handshake (never reaches HTTP upgrade).
    {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        let accept_task = spawn_single_accept(listener, pki.acceptor(), hub.clone());

        let tcp = TcpStream::connect(addr).await.expect("tcp");
        let no_cert_connector = pki.client_connector(None);
        let server_name = ServerName::try_from("localhost").expect("server name");
        let client_tls = no_cert_connector.connect(server_name, tcp).await;
        // Under TLS 1.3 the server rejects after client Finished; either connect fails or first read/write fails.
        if let Ok(mut tls) = client_tls {
            use tokio::io::AsyncReadExt;
            let mut buf = [0u8; 16];
            let read_res = tls.read(&mut buf).await;
            assert!(
                read_res.is_err() || matches!(read_res, Ok(0)),
                "TLS without client cert must fail"
            );
        }
        let server_res = accept_task.await.expect("join");
        assert!(
            server_res.is_err(),
            "server must reject missing client cert"
        );
    }

    // (b) Wrong client cert with valid node_token -> generic 401 Unauthorized "unauthorized".
    // (c) Expired token with matching cert -> identical generic 401 Unauthorized "unauthorized".
    // (c2) Unknown token, missing auth header, duplicate auth header -> identical 401 "unauthorized".
    struct RejectCase<'a> {
        cert: &'a ClientCertBundle,
        auth_hdr: Option<&'a str>,
        extra: &'a [(&'a str, &'a str)],
    }
    let dup_auth = [("authorization", "Bearer ntok_good_scoped")];
    let cases = [
        RejectCase {
            cert: &cert_other,
            auth_hdr: Some("Bearer ntok_good_scoped"),
            extra: &[],
        },
        RejectCase {
            cert: &cert_other,
            auth_hdr: Some("Bearer ntok_expired"),
            extra: &[],
        },
        RejectCase {
            cert: &cert_good,
            auth_hdr: Some("Bearer ntok_does_not_exist"),
            extra: &[],
        },
        RejectCase {
            cert: &cert_good,
            auth_hdr: None,
            extra: &[],
        },
        RejectCase {
            cert: &cert_good,
            auth_hdr: Some("Bearer ntok_good_scoped"),
            extra: &dup_auth,
        },
    ];
    for case in cases {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        let accept_task = spawn_single_accept(listener, pki.acceptor(), hub.clone());

        let err = connect_ws_client(addr, &pki, case.cert, case.auth_hdr, case.extra)
            .await
            .expect_err("must reject unauthorized handshake");
        match err {
            WsError::Http(resp) => {
                assert_eq!(resp.status(), http::StatusCode::UNAUTHORIZED);
                assert_eq!(
                    resp.body().as_deref(),
                    Some(b"unauthorized".as_slice()),
                    "all auth failures must collapse to identical generic 401 body"
                );
            }
            other => panic!("expected HTTP 401 rejection, got {other:?}"),
        }
        assert_eq!(
            accept_task.await.expect("join"),
            Err(TunnelHubError::Unauthorized)
        );
    }

    // (d) Spoofed x-tenant-id header is strictly ignored; tenant comes only from verified credential.
    // (e) Unauthorized model outside NodeScope.allowed_models is rejected without registering.
    {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        let accept_task = spawn_single_accept(listener, pki.acceptor(), hub.clone());

        let mut ws = connect_ws_client(
            addr,
            &pki,
            &cert_good,
            Some("Bearer ntok_good_scoped"),
            &[("x-tenant-id", &tenant_spoof.to_string())],
        )
        .await
        .expect("valid cred connects even with ignored spoof header");

        let identity = accept_task.await.expect("join").expect("verified");
        assert_eq!(identity.tenant_id(), tenant_real);
        assert_ne!(identity.tenant_id(), tenant_spoof);
        assert!(hub.active_nodes_for_tenant(tenant_spoof).is_empty());
        assert_eq!(hub.active_nodes_for_tenant(tenant_real).len(), 1);

        // Attempt to register one allowed model + one disallowed model -> entire registration rejected.
        send_frame(
            &mut ws,
            &TunnelFrame::RegisterModels {
                models: vec![
                    ollama_spec("local/allowed-only:7b"),
                    ollama_spec("local/forbidden-model:70b"),
                ],
            },
        )
        .await;

        let frame = recv_frame(&mut ws).await;
        assert!(
            matches!(frame, TunnelFrame::Revoke { .. }),
            "expected Revoke on unauthorized model scope, got {frame:?}"
        );

        let (_ah, asig) = abort_channel();
        let err = hub
            .dispatch_stream(
                tenant_real,
                "local/forbidden-model:70b",
                Dialect::Ollama,
                b"{}".to_vec(),
                None,
                asig,
            )
            .await
            .expect_err("forbidden model must never be registered");
        assert_eq!(err, TunnelHubError::ModelNotFound);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cross_tenant_isolation_blocks_tenant_b_from_reaching_tenant_a_node() {
    let pki = TestPki::generate();
    let cert_a = pki.issue_client("tenant-a-node");
    let tenant_a = uuid(0xA1);
    let tenant_b = uuid(0xB2);
    let node_a = uuid(0x3001);

    let mut node_auth = make_node_auth();
    register_node_cred(
        &mut node_auth,
        "ntok_tenant_a",
        node_a,
        tenant_a,
        &cert_a,
        BASE_NOW_MS - 1_000,
        BASE_NOW_MS + TOKEN_TTL_MS,
        Vec::new(),
    );
    let hub = NodeTunnelHub::new(
        Arc::new(RwLock::new(node_auth)),
        PrefixAffinityKey::new([0x55; 32]),
    )
    .with_clock(Arc::new(|| BASE_NOW_MS));

    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let accept_task = spawn_single_accept(listener, pki.acceptor(), hub.clone());

    let mut ws = connect_ws_client(addr, &pki, &cert_a, Some("Bearer ntok_tenant_a"), &[])
        .await
        .expect("connect");
    accept_task.await.expect("join").expect("accepted");

    send_frame(
        &mut ws,
        &TunnelFrame::RegisterModels {
            models: vec![ollama_spec("local/qwen3-coder:32b")],
        },
    )
    .await;
    assert!(matches!(recv_frame(&mut ws).await, TunnelFrame::Ack { .. }));

    let http_auth = make_http_auth();

    // Unauthenticated HTTP request fails closed with Unauthorized.
    let unauth_req = Request::builder().body(()).expect("req");
    let (_ah0, asig0) = abort_channel();
    assert_eq!(
        hub.dispatch_http_stream(
            &http_auth,
            &unauth_req,
            "local/qwen3-coder:32b",
            Dialect::Ollama,
            b"{}".to_vec(),
            None,
            asig0,
        )
        .await
        .expect_err("unauth"),
        TunnelHubError::Unauthorized
    );

    // Tenant B (even with spoofed x-tenant-id pointing at Tenant A!) gets ModelNotFound.
    let tenant_b_req = Request::builder()
        .header("authorization", "Bearer krm_tenant_b_key")
        .header("x-tenant-id", tenant_a.to_string())
        .body(())
        .expect("req");
    let (_ah1, asig1) = abort_channel();
    assert_eq!(
        hub.dispatch_http_stream(
            &http_auth,
            &tenant_b_req,
            "local/qwen3-coder:32b",
            Dialect::Ollama,
            b"{}".to_vec(),
            None,
            asig1,
        )
        .await
        .expect_err("tenant B must never see tenant A node"),
        TunnelHubError::ModelNotFound
    );
    assert!(hub.active_nodes_for_tenant(tenant_b).is_empty());

    // Tenant A succeeds and reaches its own node.
    let tenant_a_req = Request::builder()
        .header("authorization", "Bearer krm_tenant_a_key")
        .body(())
        .expect("req");
    let (_ah2, asig2) = abort_channel();
    let handle = hub
        .dispatch_http_stream(
            &http_auth,
            &tenant_a_req,
            "local/qwen3-coder:32b",
            Dialect::Ollama,
            b"{\"model\":\"local/qwen3-coder:32b\"}".to_vec(),
            None,
            asig2,
        )
        .await
        .expect("tenant A dispatches to own node");
    assert_eq!(handle.node_id(), node_a);

    assert!(matches!(
        recv_frame(&mut ws).await,
        TunnelFrame::StreamOpen { .. }
    ));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn prefix_affinity_consistently_selects_same_node_among_two_tenant_nodes() {
    let pki = TestPki::generate();
    let cert_1 = pki.issue_client("node-1");
    let cert_2 = pki.issue_client("node-2");
    let tenant_a = uuid(0xA1);
    let node_1 = uuid(0x4001);
    let node_2 = uuid(0x4002);

    let mut auth = make_node_auth();
    register_node_cred(
        &mut auth,
        "ntok_aff_1",
        node_1,
        tenant_a,
        &cert_1,
        BASE_NOW_MS - 1_000,
        BASE_NOW_MS + TOKEN_TTL_MS,
        Vec::new(),
    );
    register_node_cred(
        &mut auth,
        "ntok_aff_2",
        node_2,
        tenant_a,
        &cert_2,
        BASE_NOW_MS - 1_000,
        BASE_NOW_MS + TOKEN_TTL_MS,
        Vec::new(),
    );

    let hub = NodeTunnelHub::new(
        Arc::new(RwLock::new(auth)),
        PrefixAffinityKey::new([0x77; 32]),
    )
    .with_clock(Arc::new(|| BASE_NOW_MS));

    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let acceptor = pki.acceptor();
    let hub_accept = hub.clone();
    let accept_both = tokio::spawn(async move {
        for _ in 0..2 {
            let (s, _) = listener.accept().await.expect("accept");
            hub_accept
                .accept_mtls_connection(&acceptor, s)
                .await
                .expect("mtls accept");
        }
    });

    let mut ws1 = connect_ws_client(addr, &pki, &cert_1, Some("Bearer ntok_aff_1"), &[])
        .await
        .expect("ws1");
    let mut ws2 = connect_ws_client(addr, &pki, &cert_2, Some("Bearer ntok_aff_2"), &[])
        .await
        .expect("ws2");
    accept_both.await.expect("both accepted");

    for ws in [&mut ws1, &mut ws2] {
        send_frame(
            ws,
            &TunnelFrame::RegisterModels {
                models: vec![ollama_spec("local/shared-model:14b")],
            },
        )
        .await;
        assert!(matches!(recv_frame(ws).await, TunnelFrame::Ack { .. }));
    }
    wait_for_node_models(&hub, tenant_a, node_1).await;
    wait_for_node_models(&hub, tenant_a, node_2).await;

    // Repeated dispatches for the exact same normalized prefix must ALWAYS land on the same node.
    let prefix = b"system:you are a Rust kernel reviewer";
    let mut chosen_first = None;
    for _ in 0..8 {
        let (_ah, asig) = abort_channel();
        let h = hub
            .dispatch_stream(
                tenant_a,
                "local/shared-model:14b",
                Dialect::Ollama,
                br#"{"model":"local/shared-model:14b"}"#.to_vec(),
                Some(prefix),
                asig,
            )
            .await
            .expect("dispatch");
        if let Some(prev) = chosen_first {
            assert_eq!(h.node_id(), prev, "prefix affinity must be deterministic");
        } else {
            chosen_first = Some(h.node_id());
        }
        drop(h);
    }

    // Across multiple distinct prefixes, both nodes are eligible and selected by rendezvous score.
    let mut seen_nodes = HashSet::new();
    for idx in 0u32..32 {
        let p = format!("distinct-system-prefix-{idx}");
        let (_ah, asig) = abort_channel();
        let h = hub
            .dispatch_stream(
                tenant_a,
                "local/shared-model:14b",
                Dialect::Ollama,
                br#"{"model":"local/shared-model:14b"}"#.to_vec(),
                Some(p.as_bytes()),
                asig,
            )
            .await
            .expect("dispatch");
        seen_nodes.insert(h.node_id());
        drop(h);
    }
    assert_eq!(
        seen_nodes,
        HashSet::from([node_1, node_2]),
        "prefix affinity should spread across both nodes"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn instant_revoke_node_sends_revoke_closes_session_fails_inflight_and_blocks_reconnect() {
    let pki = TestPki::generate();
    let cert_a = pki.issue_client("node-revokable");
    let tenant_a = uuid(0xA1);
    let node_a = uuid(0x5001);

    let mut auth = make_node_auth();
    register_node_cred(
        &mut auth,
        "ntok_revokable",
        node_a,
        tenant_a,
        &cert_a,
        BASE_NOW_MS - 1_000,
        BASE_NOW_MS + TOKEN_TTL_MS,
        Vec::new(),
    );
    let hub = NodeTunnelHub::new(
        Arc::new(RwLock::new(auth)),
        PrefixAffinityKey::new([0x88; 32]),
    )
    .with_clock(Arc::new(|| BASE_NOW_MS));

    let acceptor = pki.acceptor();
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let hub_srv = hub.clone();
    let acc_srv = acceptor.clone();
    let srv_task = tokio::spawn(async move {
        let (s1, _) = listener.accept().await.expect("accept 1");
        let r1 = hub_srv.accept_mtls_connection(&acc_srv, s1).await;
        let (s2, _) = listener.accept().await.expect("accept 2");
        let r2 = hub_srv.accept_mtls_connection(&acc_srv, s2).await;
        (r1, r2)
    });

    let mut ws = connect_ws_client(addr, &pki, &cert_a, Some("Bearer ntok_revokable"), &[])
        .await
        .expect("initial connect");
    send_frame(
        &mut ws,
        &TunnelFrame::RegisterModels {
            models: vec![ollama_spec("local/revokable:8b")],
        },
    )
    .await;
    assert!(matches!(recv_frame(&mut ws).await, TunnelFrame::Ack { .. }));

    // Open an in-flight stream.
    let (_ah, asig) = abort_channel();
    let mut handle = hub
        .dispatch_stream(
            tenant_a,
            "local/revokable:8b",
            Dialect::Ollama,
            br#"{"model":"local/revokable:8b"}"#.to_vec(),
            None,
            asig,
        )
        .await
        .expect("open inflight stream");
    assert!(matches!(
        recv_frame(&mut ws).await,
        TunnelFrame::StreamOpen { .. }
    ));

    // Revoke the node immediately.
    let revoked = hub.revoke_node(node_a, "compromised laptop").await;
    assert!(revoked);
    assert!(hub.active_nodes_for_tenant(tenant_a).is_empty());

    // 1. Peer receives TunnelFrame::Revoke followed by socket close.
    let frame = recv_frame(&mut ws).await;
    assert_eq!(
        frame,
        TunnelFrame::Revoke {
            reason: String::from("compromised laptop"),
        }
    );
    let closed_or_eof = tokio::time::timeout(Duration::from_secs(2), ws.next())
        .await
        .expect("close timeout");
    assert!(
        matches!(
            closed_or_eof,
            None | Some(Ok(Message::Close(_))) | Some(Err(_))
        ),
        "expected closed WSS after Revoke, got {closed_or_eof:?}"
    );

    // 2. In-flight stream fails with NodeDisconnected.
    let stream_res = tokio::time::timeout(Duration::from_secs(2), handle.next_chunk())
        .await
        .expect("inflight stream fail timeout");
    assert_eq!(stream_res, Some(Err(TunnelHubError::NodeDisconnected)));

    // 3. Reconnect attempt is rejected with generic 401 Unauthorized "unauthorized".
    let reconnect_err = connect_ws_client(addr, &pki, &cert_a, Some("Bearer ntok_revokable"), &[])
        .await
        .expect_err("revoked node must be blocked on reconnect");
    match reconnect_err {
        WsError::Http(resp) => {
            assert_eq!(resp.status(), http::StatusCode::UNAUTHORIZED);
            assert_eq!(resp.body().as_deref(), Some(b"unauthorized".as_slice()));
        }
        other => panic!("expected HTTP 401 on reconnect, got {other:?}"),
    }

    let (r1, r2) = srv_task.await.expect("srv join");
    assert!(r1.is_ok());
    assert_eq!(r2, Err(TunnelHubError::Unauthorized));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn drop_and_abort_deliver_stream_cancel_under_50ms_i08() {
    let pki = TestPki::generate();
    let cert_a = pki.issue_client("node-cancel");
    let tenant_a = uuid(0xA1);
    let node_a = uuid(0x6001);

    let mut auth = make_node_auth();
    register_node_cred(
        &mut auth,
        "ntok_cancel",
        node_a,
        tenant_a,
        &cert_a,
        BASE_NOW_MS - 1_000,
        BASE_NOW_MS + TOKEN_TTL_MS,
        Vec::new(),
    );
    let hub = NodeTunnelHub::new(
        Arc::new(RwLock::new(auth)),
        PrefixAffinityKey::new([0x99; 32]),
    )
    .with_clock(Arc::new(|| BASE_NOW_MS));

    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let accept_task = spawn_single_accept(listener, pki.acceptor(), hub.clone());

    let mut ws = connect_ws_client(addr, &pki, &cert_a, Some("Bearer ntok_cancel"), &[])
        .await
        .expect("connect");
    accept_task.await.expect("join").expect("accepted");

    send_frame(
        &mut ws,
        &TunnelFrame::RegisterModels {
            models: vec![openai_spec("local/fast-abort:8b")],
        },
    )
    .await;
    assert!(matches!(recv_frame(&mut ws).await, TunnelFrame::Ack { .. }));

    // Case 1: Dropping NodeStreamHandle delivers StreamCancel in < 50ms.
    let (_ah1, asig1) = abort_channel();
    let mut handle1 = hub
        .dispatch_stream(
            tenant_a,
            "local/fast-abort:8b",
            Dialect::OpenAi,
            br#"{"model":"local/fast-abort:8b"}"#.to_vec(),
            None,
            asig1,
        )
        .await
        .expect("open 1");
    let req_id_1 = handle1.request_id().to_owned();
    assert!(matches!(
        recv_frame(&mut ws).await,
        TunnelFrame::StreamOpen { .. }
    ));

    // Emit one chunk and verify client receives it before dropping.
    send_frame(
        &mut ws,
        &TunnelFrame::StreamChunk {
            request_id: req_id_1.clone(),
            chunk: b"data: {\"tok\":1}\n\n".to_vec(),
        },
    )
    .await;
    let first = handle1.next_chunk().await.expect("chunk").expect("ok");
    assert_eq!(first, b"data: {\"tok\":1}\n\n");

    let started = Instant::now();
    drop(handle1);

    let frame = tokio::time::timeout(Duration::from_millis(50), recv_frame(&mut ws))
        .await
        .expect("I-08 violated: StreamCancel on drop must arrive within 50ms");
    let elapsed = started.elapsed();
    assert_eq!(
        frame,
        TunnelFrame::StreamCancel {
            request_id: req_id_1
        }
    );
    assert!(
        elapsed < Duration::from_millis(50),
        "I-08 violated on drop: took {elapsed:?}"
    );

    // Case 2: Triggering caller AbortSignal delivers StreamCancel in < 50ms even when handle is still held.
    let (ah2, asig2) = abort_channel();
    let mut handle2 = hub
        .dispatch_stream(
            tenant_a,
            "local/fast-abort:8b",
            Dialect::OpenAi,
            br#"{"model":"local/fast-abort:8b"}"#.to_vec(),
            None,
            asig2,
        )
        .await
        .expect("open 2");
    let req_id_2 = handle2.request_id().to_owned();
    assert!(matches!(
        recv_frame(&mut ws).await,
        TunnelFrame::StreamOpen { .. }
    ));

    let started2 = Instant::now();
    ah2.abort();

    let frame2 = tokio::time::timeout(Duration::from_millis(50), recv_frame(&mut ws))
        .await
        .expect("I-08 violated: StreamCancel on AbortSignal must arrive within 50ms");
    let elapsed2 = started2.elapsed();
    assert_eq!(
        frame2,
        TunnelFrame::StreamCancel {
            request_id: req_id_2
        }
    );
    assert!(
        elapsed2 < Duration::from_millis(50),
        "I-08 violated on AbortSignal: took {elapsed2:?}"
    );
    assert!(handle2.next_chunk().await.is_none());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn error_redaction_tls_validation_and_reconnect_aba_safety() {
    let pki = TestPki::generate();

    // 1. build_mtls_server_config fails closed on empty chain, empty roots, or garbage DER.
    assert_eq!(
        build_mtls_server_config(
            Vec::new(),
            pki.server_key.clone_key(),
            vec![pki.ca_der.clone()],
        )
        .expect_err("empty server cert chain"),
        TunnelHubError::InvalidTlsConfig
    );
    assert_eq!(
        build_mtls_server_config(
            vec![pki.server_der.clone()],
            pki.server_key.clone_key(),
            Vec::new(),
        )
        .expect_err("empty client CA roots"),
        TunnelHubError::InvalidTlsConfig
    );
    assert_eq!(
        build_mtls_server_config(
            vec![pki.server_der.clone()],
            pki.server_key.clone_key(),
            vec![CertificateDer::from(b"not-a-valid-x509-cert".to_vec())],
        )
        .expect_err("invalid client CA DER"),
        TunnelHubError::InvalidTlsConfig
    );

    // 2. TunnelHubError::StreamFailed redacts message in Debug and Display (I-01, I-02).
    let secret = "sk-live-DO_NOT_LEAK_PROMPT_42";
    let err = TunnelHubError::StreamFailed {
        status: 502,
        message: format!("upstream leaked {secret}"),
    };
    assert!(!format!("{err:?}").contains(secret));
    assert!(!format!("{err}").contains(secret));
    assert!(format!("{err}").contains("502"));

    // 3. Reconnect ABA safety: same node_id reconnecting replaces old session without old cleanup removing new session.
    let cert_a = pki.issue_client("node-reconnect");
    let tenant_a = uuid(0xA1);
    let node_a = uuid(0x7001);

    let mut auth = make_node_auth();
    register_node_cred(
        &mut auth,
        "ntok_reconnect",
        node_a,
        tenant_a,
        &cert_a,
        BASE_NOW_MS - 1_000,
        BASE_NOW_MS + TOKEN_TTL_MS,
        Vec::new(),
    );
    let hub = NodeTunnelHub::new(
        Arc::new(RwLock::new(auth)),
        PrefixAffinityKey::new([0xAA; 32]),
    )
    .with_clock(Arc::new(|| BASE_NOW_MS));

    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let acceptor = pki.acceptor();
    let accepted_count = Arc::new(AtomicUsize::new(0));
    let ac = Arc::clone(&accepted_count);
    let hub_srv = hub.clone();
    let srv = tokio::spawn(async move {
        for _ in 0..2 {
            let (s, _) = listener.accept().await.expect("accept");
            hub_srv
                .accept_mtls_connection(&acceptor, s)
                .await
                .expect("accept ok");
            ac.fetch_add(1, Ordering::SeqCst);
        }
    });

    let mut ws_old = connect_ws_client(addr, &pki, &cert_a, Some("Bearer ntok_reconnect"), &[])
        .await
        .expect("old connect");
    send_frame(
        &mut ws_old,
        &TunnelFrame::RegisterModels {
            models: vec![ollama_spec("local/old:1b")],
        },
    )
    .await;
    assert!(matches!(
        recv_frame(&mut ws_old).await,
        TunnelFrame::Ack { .. }
    ));

    // Reconnect same node_id while old connection is still open.
    let mut ws_new = connect_ws_client(addr, &pki, &cert_a, Some("Bearer ntok_reconnect"), &[])
        .await
        .expect("new connect");
    srv.await.expect("srv join");
    assert_eq!(accepted_count.load(Ordering::SeqCst), 2);

    // Wait briefly so old pump task completes cleanup, then verify new session is STILL active!
    let _ = tokio::time::timeout(Duration::from_secs(1), ws_old.next()).await;
    drop(ws_old);
    tokio::time::sleep(Duration::from_millis(30)).await;

    send_frame(
        &mut ws_new,
        &TunnelFrame::RegisterModels {
            models: vec![ollama_spec("local/new:7b")],
        },
    )
    .await;
    assert!(matches!(
        recv_frame(&mut ws_new).await,
        TunnelFrame::Ack { .. }
    ));

    let active = hub.active_nodes_for_tenant(tenant_a);
    assert_eq!(active.len(), 1);
    assert_eq!(active[0].0, node_a);
    assert_eq!(active[0].1.len(), 1);
    assert_eq!(active[0].1[0].model_id, "local/new:7b");

    // 4. StreamError propagation and redacted Debug on hub/handle/error.
    let hub_debug = format!("{hub:?}");
    assert!(hub_debug.contains("NodeTunnelHub"));
    assert!(hub_debug.contains("[redacted]"));
    assert!(!hub_debug.contains("ntok_reconnect"));

    let (_ah_err, asig_err) = abort_channel();
    let mut err_handle = hub
        .dispatch_stream(
            tenant_a,
            "local/new:7b",
            Dialect::Ollama,
            br#"{"model":"local/new:7b"}"#.to_vec(),
            None,
            asig_err,
        )
        .await
        .expect("dispatch for StreamError");
    let handle_debug = format!("{err_handle:?}");
    assert!(handle_debug.contains("NodeStreamHandle"));
    let req_id_err = err_handle.request_id().to_owned();
    assert!(matches!(
        recv_frame(&mut ws_new).await,
        TunnelFrame::StreamOpen { .. }
    ));
    send_frame(
        &mut ws_new,
        &TunnelFrame::StreamError {
            request_id: req_id_err,
            status: 503,
            message: String::from("local gpu OOM"),
        },
    )
    .await;
    let stream_err = err_handle
        .next_chunk()
        .await
        .expect("error item")
        .expect_err("expected StreamFailed");
    assert_eq!(
        stream_err,
        TunnelHubError::StreamFailed {
            status: 503,
            message: String::from("local gpu OOM"),
        }
    );
    assert!(!format!("{stream_err:?}").contains("local gpu OOM"));
    assert!(!format!("{stream_err}").contains("local gpu OOM"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn backpressure_burst_at_exact_capacity_delivers_all_chunks_and_clean_stream_end() {
    let pki = TestPki::generate();
    let cert_a = pki.issue_client("node-burst");
    let tenant_a = uuid(0xA1);
    let node_a = uuid(0x8001);

    let mut auth = make_node_auth();
    register_node_cred(
        &mut auth,
        "ntok_burst",
        node_a,
        tenant_a,
        &cert_a,
        BASE_NOW_MS - 1_000,
        BASE_NOW_MS + TOKEN_TTL_MS,
        Vec::new(),
    );
    let hub = NodeTunnelHub::new(
        Arc::new(RwLock::new(auth)),
        PrefixAffinityKey::new([0xBB; 32]),
    )
    .with_clock(Arc::new(|| BASE_NOW_MS));

    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let accept_task = spawn_single_accept(listener, pki.acceptor(), hub.clone());

    let mut ws = connect_ws_client(addr, &pki, &cert_a, Some("Bearer ntok_burst"), &[])
        .await
        .expect("connect");
    accept_task.await.expect("join").expect("accepted");

    send_frame(
        &mut ws,
        &TunnelFrame::RegisterModels {
            models: vec![openai_spec("local/burst:8b")],
        },
    )
    .await;
    assert!(matches!(recv_frame(&mut ws).await, TunnelFrame::Ack { .. }));

    // 1. Burst exact INBOUND_STREAM_QUEUE_CAPACITY (256) chunks + StreamEnd BEFORE first next_chunk().
    let (_ah1, asig1) = abort_channel();
    let mut handle1 = hub
        .dispatch_stream(
            tenant_a,
            "local/burst:8b",
            Dialect::OpenAi,
            br#"{"model":"local/burst:8b"}"#.to_vec(),
            None,
            asig1,
        )
        .await
        .expect("open burst stream");
    let req_id_1 = handle1.request_id().to_owned();
    assert!(matches!(
        recv_frame(&mut ws).await,
        TunnelFrame::StreamOpen { .. }
    ));

    const EXACT_BURST: usize = 256;
    for idx in 0..EXACT_BURST {
        let chunk = format!("data: {{\"idx\":{idx}}}\n\n").into_bytes();
        send_frame(
            &mut ws,
            &TunnelFrame::StreamChunk {
                request_id: req_id_1.clone(),
                chunk,
            },
        )
        .await;
    }
    send_frame(
        &mut ws,
        &TunnelFrame::StreamEnd {
            request_id: req_id_1,
            usage: None,
        },
    )
    .await;

    // Wait briefly so the WSS reader processes all 256 chunks + StreamEnd before client starts reading.
    tokio::time::sleep(Duration::from_millis(30)).await;

    let mut received = 0usize;
    while let Some(res) = handle1.next_chunk().await {
        let bytes = res.expect("every burst chunk must succeed without NodeDisconnected");
        let expected = format!("data: {{\"idx\":{received}}}\n\n").into_bytes();
        assert_eq!(bytes, expected);
        received += 1;
    }
    assert_eq!(received, EXACT_BURST);

    // 2. Exceeding total buffered capacity (client queue 64 + inbound queue 256) triggers
    //    BackpressureFull + StreamCancel cleanly without stalling the session.
    let (_ah2, asig2) = abort_channel();
    let mut handle2 = hub
        .dispatch_stream(
            tenant_a,
            "local/burst:8b",
            Dialect::OpenAi,
            br#"{"model":"local/burst:8b"}"#.to_vec(),
            None,
            asig2,
        )
        .await
        .expect("open overflow stream");
    let req_id_2 = handle2.request_id().to_owned();
    assert!(matches!(
        recv_frame(&mut ws).await,
        TunnelFrame::StreamOpen { .. }
    ));

    for idx in 0..400usize {
        let chunk = format!("data: {{\"o\":{idx}}}\n\n").into_bytes();
        send_frame(
            &mut ws,
            &TunnelFrame::StreamChunk {
                request_id: req_id_2.clone(),
                chunk,
            },
        )
        .await;
    }

    // Peer must receive StreamCancel due to inbound backpressure overflow.
    assert_eq!(
        recv_frame(&mut ws).await,
        TunnelFrame::StreamCancel {
            request_id: req_id_2
        }
    );

    // Draining the handle must terminate with Err(TunnelHubError::BackpressureFull).
    let mut saw_backpressure = false;
    while let Some(res) = handle2.next_chunk().await {
        if let Err(err) = res {
            assert_eq!(err, TunnelHubError::BackpressureFull);
            saw_backpressure = true;
            break;
        }
    }
    assert!(saw_backpressure, "expected BackpressureFull terminal error");

    // Session remains healthy for subsequent heartbeats.
    send_frame(
        &mut ws,
        &TunnelFrame::Heartbeat {
            seq: 99,
            timestamp_ms: BASE_NOW_MS,
        },
    )
    .await;
    assert_eq!(
        recv_frame(&mut ws).await,
        TunnelFrame::HeartbeatAck { seq: 99 }
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn hub_bidirectional_heartbeat_keeps_idle_session_alive_past_idle_timeout() {
    let pki = TestPki::generate();
    let cert_a = pki.issue_client("node-hb-alive");
    let tenant_a = uuid(0xA1);
    let node_a = uuid(0x9001);

    let mut auth = make_node_auth();
    register_node_cred(
        &mut auth,
        "ntok_hb_alive",
        node_a,
        tenant_a,
        &cert_a,
        BASE_NOW_MS - 1_000,
        BASE_NOW_MS + TOKEN_TTL_MS,
        Vec::new(),
    );
    // Heartbeat every 40ms -> default idle_timeout_ms = 3 * 40ms = 120ms.
    let hub = NodeTunnelHub::new(
        Arc::new(RwLock::new(auth)),
        PrefixAffinityKey::new([0xC1; 32]),
    )
    .with_clock(Arc::new(|| BASE_NOW_MS))
    .with_heartbeat_interval_ms(40);

    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let accept_task = spawn_single_accept(listener, pki.acceptor(), hub.clone());

    let mut ws = connect_ws_client(addr, &pki, &cert_a, Some("Bearer ntok_hb_alive"), &[])
        .await
        .expect("connect");
    accept_task.await.expect("join").expect("accepted");

    send_frame(
        &mut ws,
        &TunnelFrame::RegisterModels {
            models: vec![openai_spec("local/hb-alive:8b")],
        },
    )
    .await;
    loop {
        match recv_frame(&mut ws).await {
            TunnelFrame::Ack {
                heartbeat_interval_ms,
                ..
            } => {
                assert_eq!(heartbeat_interval_ms, 40);
                break;
            }
            TunnelFrame::Heartbeat { seq, .. } => {
                send_frame(&mut ws, &TunnelFrame::HeartbeatAck { seq }).await;
            }
            other => panic!("expected Ack or Heartbeat, got {other:?}"),
        }
    }

    // Respond to hub-initiated heartbeats across > 2x idle_timeout (260ms vs 120ms).
    let started = Instant::now();
    let mut heartbeats_acked = 0u64;
    let mut last_seq = 0u64;
    while started.elapsed() < Duration::from_millis(260) || heartbeats_acked < 4 {
        match recv_frame(&mut ws).await {
            TunnelFrame::Heartbeat { seq, timestamp_ms } => {
                assert!(seq > last_seq, "heartbeat seq must strictly increase");
                assert_eq!(timestamp_ms, BASE_NOW_MS);
                last_seq = seq;
                heartbeats_acked += 1;
                send_frame(&mut ws, &TunnelFrame::HeartbeatAck { seq }).await;
            }
            other => panic!("expected hub Heartbeat, got {other:?}"),
        }
    }
    assert!(heartbeats_acked >= 4);

    // Session must remain active and able to dispatch new streams cleanly.
    let active = hub.active_nodes_for_tenant(tenant_a);
    assert_eq!(active.len(), 1);
    assert_eq!(active[0].0, node_a);

    let (_ah, asig) = abort_channel();
    let mut handle = hub
        .dispatch_stream(
            tenant_a,
            "local/hb-alive:8b",
            Dialect::OpenAi,
            br#"{"model":"local/hb-alive:8b"}"#.to_vec(),
            None,
            asig,
        )
        .await
        .expect("dispatch after idle heartbeat survival");
    let req_id = handle.request_id().to_owned();

    loop {
        match recv_frame(&mut ws).await {
            TunnelFrame::Heartbeat { seq, .. } => {
                send_frame(&mut ws, &TunnelFrame::HeartbeatAck { seq }).await;
            }
            TunnelFrame::StreamOpen { request_id, .. } => {
                assert_eq!(request_id, req_id);
                break;
            }
            other => panic!("expected StreamOpen or Heartbeat, got {other:?}"),
        }
    }
    send_frame(
        &mut ws,
        &TunnelFrame::StreamEnd {
            request_id: req_id,
            usage: None,
        },
    )
    .await;
    assert!(handle.next_chunk().await.is_none());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn half_open_silent_node_is_evicted_after_idle_timeout_and_fails_inflight_stream() {
    let pki = TestPki::generate();
    let cert_a = pki.issue_client("node-half-open");
    let tenant_a = uuid(0xA1);
    let node_a = uuid(0x9002);

    let mut auth = make_node_auth();
    register_node_cred(
        &mut auth,
        "ntok_half_open",
        node_a,
        tenant_a,
        &cert_a,
        BASE_NOW_MS - 1_000,
        BASE_NOW_MS + TOKEN_TTL_MS,
        Vec::new(),
    );
    let hub = NodeTunnelHub::new(
        Arc::new(RwLock::new(auth)),
        PrefixAffinityKey::new([0xC2; 32]),
    )
    .with_clock(Arc::new(|| BASE_NOW_MS))
    .with_heartbeat_interval_ms(40)
    .with_idle_timeout_ms(120);

    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let accept_task = spawn_single_accept(listener, pki.acceptor(), hub.clone());

    let mut ws = connect_ws_client(addr, &pki, &cert_a, Some("Bearer ntok_half_open"), &[])
        .await
        .expect("connect");
    accept_task.await.expect("join").expect("accepted");

    send_frame(
        &mut ws,
        &TunnelFrame::RegisterModels {
            models: vec![openai_spec("local/half-open:8b")],
        },
    )
    .await;
    assert!(matches!(recv_frame(&mut ws).await, TunnelFrame::Ack { .. }));

    // Open an in-flight stream, then keep the TCP/WSS socket open without sending ANY response.
    let (_ah, asig) = abort_channel();
    let mut handle = hub
        .dispatch_stream(
            tenant_a,
            "local/half-open:8b",
            Dialect::OpenAi,
            br#"{"model":"local/half-open:8b"}"#.to_vec(),
            None,
            asig,
        )
        .await
        .expect("open stream");

    // Keep `ws` alive (half-open peer) without replying to heartbeats or sending chunks.
    let _held_ws = ws;

    let stream_res = tokio::time::timeout(Duration::from_secs(2), handle.next_chunk())
        .await
        .expect("in-flight stream must fail after idle timeout instead of hanging");
    assert_eq!(stream_res, Some(Err(TunnelHubError::NodeDisconnected)));

    // Wait for hub pump cleanup to evict the dead node.
    let mut evicted = false;
    for _ in 0..100 {
        if hub.active_nodes_for_tenant(tenant_a).is_empty() {
            evicted = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(evicted, "silent half-open node must be evicted from hub");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn active_session_credential_expiry_emits_revoke_closes_session_and_rejects_dispatch() {
    let pki = TestPki::generate();
    let cert_a = pki.issue_client("node-expiring");
    let tenant_a = uuid(0xA1);
    let node_a = uuid(0x9003);
    let expires_at_ms = BASE_NOW_MS + 60_000;

    let virtual_clock = Arc::new(AtomicU64::new(BASE_NOW_MS));
    let clock_reader = Arc::clone(&virtual_clock);

    let mut auth = make_node_auth();
    register_node_cred(
        &mut auth,
        "ntok_expiring",
        node_a,
        tenant_a,
        &cert_a,
        BASE_NOW_MS - 1_000,
        expires_at_ms,
        Vec::new(),
    );
    let hub = NodeTunnelHub::with_config(
        Arc::new(RwLock::new(auth)),
        PrefixAffinityKey::new([0xC3; 32]),
        NodeTunnelHubConfig {
            expiry_check_cap_ms: Some(25),
            ..NodeTunnelHubConfig::default()
        },
    )
    .with_clock(Arc::new(move || clock_reader.load(Ordering::SeqCst)));

    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let accept_task = spawn_single_accept(listener, pki.acceptor(), hub.clone());

    let mut ws = connect_ws_client(addr, &pki, &cert_a, Some("Bearer ntok_expiring"), &[])
        .await
        .expect("connect");
    let identity = accept_task.await.expect("join").expect("accepted");
    assert_eq!(identity.expires_at_ms(), expires_at_ms);

    send_frame(
        &mut ws,
        &TunnelFrame::RegisterModels {
            models: vec![openai_spec("local/expiring:8b")],
        },
    )
    .await;
    assert!(matches!(recv_frame(&mut ws).await, TunnelFrame::Ack { .. }));

    // Open an in-flight stream while credential is still valid.
    let (_ah1, asig1) = abort_channel();
    let mut inflight = hub
        .dispatch_stream(
            tenant_a,
            "local/expiring:8b",
            Dialect::OpenAi,
            br#"{"model":"local/expiring:8b"}"#.to_vec(),
            None,
            asig1,
        )
        .await
        .expect("dispatch before expiry");
    assert!(matches!(
        recv_frame(&mut ws).await,
        TunnelFrame::StreamOpen { .. }
    ));

    // Advance virtual clock to exact expiry boundary.
    virtual_clock.store(expires_at_ms, Ordering::SeqCst);

    // Active listing and new dispatches immediately reject the expired session.
    assert!(hub.active_nodes_for_tenant(tenant_a).is_empty());
    let (_ah2, asig2) = abort_channel();
    let dispatch_err = hub
        .dispatch_stream(
            tenant_a,
            "local/expiring:8b",
            Dialect::OpenAi,
            b"{}".to_vec(),
            None,
            asig2,
        )
        .await
        .expect_err("expired session must reject new dispatches");
    assert_eq!(dispatch_err, TunnelHubError::ModelNotFound);

    // Hub pump detects expiry, emits Revoke("credential expired"), and closes the session.
    let revoke_frame = loop {
        match recv_frame(&mut ws).await {
            TunnelFrame::Heartbeat { .. } => continue,
            frame => break frame,
        }
    };
    assert_eq!(
        revoke_frame,
        TunnelFrame::Revoke {
            reason: String::from("credential expired"),
        }
    );

    let closed_or_eof = tokio::time::timeout(Duration::from_secs(2), ws.next())
        .await
        .expect("close timeout after expiry revoke");
    assert!(
        matches!(
            closed_or_eof,
            None | Some(Ok(Message::Close(_))) | Some(Err(_))
        ),
        "expected closed WSS after expiry Revoke, got {closed_or_eof:?}"
    );

    // Existing in-flight stream fails with NodeDisconnected.
    let stream_res = tokio::time::timeout(Duration::from_secs(2), inflight.next_chunk())
        .await
        .expect("inflight stream fail timeout");
    assert_eq!(stream_res, Some(Err(TunnelHubError::NodeDisconnected)));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn oversized_stream_open_payload_returns_payload_too_large() {
    let pki = TestPki::generate();
    let cert_a = pki.issue_client("node-oversized");
    let tenant_a = uuid(0xA1);
    let node_a = uuid(0x9004);

    let mut auth = make_node_auth();
    register_node_cred(
        &mut auth,
        "ntok_oversized",
        node_a,
        tenant_a,
        &cert_a,
        BASE_NOW_MS - 1_000,
        BASE_NOW_MS + TOKEN_TTL_MS,
        Vec::new(),
    );
    let hub = NodeTunnelHub::new(
        Arc::new(RwLock::new(auth)),
        PrefixAffinityKey::new([0xC4; 32]),
    )
    .with_clock(Arc::new(|| BASE_NOW_MS));

    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let accept_task = spawn_single_accept(listener, pki.acceptor(), hub.clone());

    let mut ws = connect_ws_client(addr, &pki, &cert_a, Some("Bearer ntok_oversized"), &[])
        .await
        .expect("connect");
    accept_task.await.expect("join").expect("accepted");

    send_frame(
        &mut ws,
        &TunnelFrame::RegisterModels {
            models: vec![openai_spec("local/oversized:8b")],
        },
    )
    .await;
    assert!(matches!(recv_frame(&mut ws).await, TunnelFrame::Ack { .. }));

    let oversized_payload = vec![b'x'; MAX_TUNNEL_FRAME_BYTES + 1];
    let (_ah, asig) = abort_channel();
    let err = hub
        .dispatch_stream(
            tenant_a,
            "local/oversized:8b",
            Dialect::OpenAi,
            oversized_payload,
            None,
            asig,
        )
        .await
        .expect_err("oversized StreamOpen payload must fail with PayloadTooLarge");
    assert_eq!(err, TunnelHubError::PayloadTooLarge);
    assert_eq!(format!("{err:?}"), "PayloadTooLarge");
    assert_eq!(
        format!("{err}"),
        "tunnel frame payload exceeds maximum wire size"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn dispatch_rejects_model_mismatch_and_duplicate_key_smuggling_before_opening_stream() {
    let pki = TestPki::generate();
    let cert_a = pki.issue_client("node-model-auth");
    let tenant_a = uuid(0xA1);
    let node_a = uuid(0x9005);

    let mut auth = make_node_auth();
    register_node_cred(
        &mut auth,
        "ntok_model_auth",
        node_a,
        tenant_a,
        &cert_a,
        BASE_NOW_MS - 1_000,
        BASE_NOW_MS + TOKEN_TTL_MS,
        vec![String::from("local/allowed:8b")],
    );
    let hub = NodeTunnelHub::new(
        Arc::new(RwLock::new(auth)),
        PrefixAffinityKey::new([0xC5; 32]),
    )
    .with_clock(Arc::new(|| BASE_NOW_MS));

    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let accept_task = spawn_single_accept(listener, pki.acceptor(), hub.clone());

    let mut ws = connect_ws_client(addr, &pki, &cert_a, Some("Bearer ntok_model_auth"), &[])
        .await
        .expect("connect");
    accept_task.await.expect("join").expect("accepted");

    send_frame(
        &mut ws,
        &TunnelFrame::RegisterModels {
            models: vec![ollama_spec("local/allowed:8b")],
        },
    )
    .await;
    assert!(matches!(recv_frame(&mut ws).await, TunnelFrame::Ack { .. }));

    // Same-dialect fast-path rejections (mismatch, duplicate-key smuggling, missing, non-JSON).
    let bad_fast_path: [&[u8]; 6] = [
        br#"{"model":"local/secret:70b","stream":true}"#,
        br#"{"model":"local/allowed:8b","model":"local/secret:70b"}"#,
        br#"{"model":"local/allowed:8b","model":"local/allowed:8b"}"#,
        br#"{"messages":[{"role":"user","content":"hi"}]}"#,
        br#"{"model":""}"#,
        b"{not-json",
    ];
    for payload in bad_fast_path {
        let (_ah, asig) = abort_channel();
        let err = hub
            .dispatch_stream(
                tenant_a,
                "local/allowed:8b",
                Dialect::Ollama,
                payload.to_vec(),
                None,
                asig,
            )
            .await
            .expect_err("must reject mismatched/smuggled payload model");
        assert_eq!(err, TunnelHubError::ModelMismatch);
        assert_eq!(format!("{err:?}"), "ModelMismatch");
        assert!(!format!("{err}").contains("local/secret:70b"));
    }

    // Cross-dialect translation (Anthropic -> Ollama) with mismatched payload model.
    let bad_anthropic = br#"{
        "model": "local/secret:70b",
        "max_tokens": 64,
        "stream": true,
        "messages": [{"role": "user", "content": "hi"}]
    }"#;
    let (_ah, asig) = abort_channel();
    let err_x = hub
        .dispatch_stream(
            tenant_a,
            "local/allowed:8b",
            Dialect::Anthropic,
            bad_anthropic.to_vec(),
            None,
            asig,
        )
        .await
        .expect_err("cross-dialect mismatched model must be rejected");
    assert_eq!(err_x, TunnelHubError::ModelMismatch);

    // Prove ZERO StreamOpen frames were sent to the node by checking the next frame is HeartbeatAck.
    send_frame(
        &mut ws,
        &TunnelFrame::Heartbeat {
            seq: 77,
            timestamp_ms: BASE_NOW_MS,
        },
    )
    .await;
    assert_eq!(
        recv_frame(&mut ws).await,
        TunnelFrame::HeartbeatAck { seq: 77 }
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn hub_stream_idle_and_total_timeouts_cancel_node_and_yield_stream_timeout() {
    let pki = TestPki::generate();
    let cert_a = pki.issue_client("node-stream-timeout");
    let tenant_a = uuid(0xA1);
    let node_a = uuid(0x9006);

    let mut auth = make_node_auth();
    register_node_cred(
        &mut auth,
        "ntok_stream_timeout",
        node_a,
        tenant_a,
        &cert_a,
        BASE_NOW_MS - 1_000,
        BASE_NOW_MS + TOKEN_TTL_MS,
        Vec::new(),
    );
    let hub = NodeTunnelHub::new(
        Arc::new(RwLock::new(auth)),
        PrefixAffinityKey::new([0xC6; 32]),
    )
    .with_clock(Arc::new(|| BASE_NOW_MS))
    .with_stream_idle_timeout_ms(80)
    .with_stream_total_timeout_ms(180);

    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let accept_task = spawn_single_accept(listener, pki.acceptor(), hub.clone());

    let mut ws = connect_ws_client(addr, &pki, &cert_a, Some("Bearer ntok_stream_timeout"), &[])
        .await
        .expect("connect");
    accept_task.await.expect("join").expect("accepted");

    send_frame(
        &mut ws,
        &TunnelFrame::RegisterModels {
            models: vec![openai_spec("local/timeout:8b")],
        },
    )
    .await;
    assert!(matches!(recv_frame(&mut ws).await, TunnelFrame::Ack { .. }));

    // Case 1: Idle timeout after first chunk -> yields StreamTimeout and sends StreamCancel to node.
    let (_ah1, asig1) = abort_channel();
    let mut handle1 = hub
        .dispatch_stream(
            tenant_a,
            "local/timeout:8b",
            Dialect::OpenAi,
            br#"{"model":"local/timeout:8b"}"#.to_vec(),
            None,
            asig1,
        )
        .await
        .expect("open idle timeout stream");
    let req_id_1 = handle1.request_id().to_owned();
    assert!(matches!(
        recv_frame(&mut ws).await,
        TunnelFrame::StreamOpen { .. }
    ));

    send_frame(
        &mut ws,
        &TunnelFrame::StreamChunk {
            request_id: req_id_1.clone(),
            chunk: b"data: {\"tok\":1}\n\n".to_vec(),
        },
    )
    .await;
    assert_eq!(
        handle1.next_chunk().await,
        Some(Ok(b"data: {\"tok\":1}\n\n".to_vec()))
    );

    // Stay silent past stream_idle_timeout_ms (80ms).
    let err1 = tokio::time::timeout(Duration::from_secs(2), handle1.next_chunk())
        .await
        .expect("idle timeout result")
        .expect("stream item")
        .expect_err("expected StreamTimeout");
    assert_eq!(err1, TunnelHubError::StreamTimeout);
    assert_eq!(format!("{err1:?}"), "StreamTimeout");
    assert_eq!(format!("{err1}"), "local node inference stream timed out");

    assert_eq!(
        recv_frame(&mut ws).await,
        TunnelFrame::StreamCancel {
            request_id: req_id_1
        }
    );

    // Case 2: Total stream timeout fires even while node continuously trickles chunks < idle_timeout.
    let (_ah2, asig2) = abort_channel();
    let mut handle2 = hub
        .dispatch_stream(
            tenant_a,
            "local/timeout:8b",
            Dialect::OpenAi,
            br#"{"model":"local/timeout:8b"}"#.to_vec(),
            None,
            asig2,
        )
        .await
        .expect("open total timeout stream");
    let req_id_2 = handle2.request_id().to_owned();
    assert!(matches!(
        recv_frame(&mut ws).await,
        TunnelFrame::StreamOpen { .. }
    ));

    let trickler_req_id = req_id_2.clone();
    let node_task = tokio::spawn(async move {
        let mut saw_cancel = false;
        let mut tick = tokio::time::interval(Duration::from_millis(25));
        for _ in 0..30 {
            tokio::select! {
                _ = tick.tick() => {
                    send_frame(
                        &mut ws,
                        &TunnelFrame::StreamChunk {
                            request_id: trickler_req_id.clone(),
                            chunk: b"data: {\"tok\":0}\n\n".to_vec(),
                        },
                    ).await;
                }
                msg = ws.next() => {
                    if let Some(Ok(Message::Binary(bytes))) = msg
                        && let Ok(TunnelFrame::StreamCancel { request_id }) = TunnelFrame::decode_bytes(bytes.as_slice())
                        && request_id == trickler_req_id
                    {
                        saw_cancel = true;
                        break;
                    }
                }
            }
        }
        (ws, saw_cancel)
    });

    let mut saw_timeout = false;
    while let Some(res) = tokio::time::timeout(Duration::from_secs(2), handle2.next_chunk())
        .await
        .expect("total timeout stream item")
    {
        match res {
            Ok(_) => {}
            Err(TunnelHubError::StreamTimeout) => {
                saw_timeout = true;
                break;
            }
            Err(other) => panic!("unexpected error: {other:?}"),
        }
    }
    assert!(saw_timeout, "expected StreamTimeout on total deadline");
    let (mut ws, saw_cancel) = node_task.await.expect("node task join");
    assert!(
        saw_cancel,
        "node must receive StreamCancel on total timeout"
    );

    // Verify session stays healthy and active_streams slot was cleaned up.
    let (_ah3, asig3) = abort_channel();
    let mut handle3 = hub
        .dispatch_stream(
            tenant_a,
            "local/timeout:8b",
            Dialect::OpenAi,
            br#"{"model":"local/timeout:8b"}"#.to_vec(),
            None,
            asig3,
        )
        .await
        .expect("follow-up stream after timeouts");
    let req_id_3 = handle3.request_id().to_owned();
    assert!(matches!(
        recv_frame(&mut ws).await,
        TunnelFrame::StreamOpen { .. }
    ));
    send_frame(
        &mut ws,
        &TunnelFrame::StreamChunk {
            request_id: req_id_3.clone(),
            chunk: b"data: [DONE]\n\n".to_vec(),
        },
    )
    .await;
    send_frame(
        &mut ws,
        &TunnelFrame::StreamEnd {
            request_id: req_id_3,
            usage: None,
        },
    )
    .await;
    assert_eq!(
        handle3.next_chunk().await,
        Some(Ok(b"data: [DONE]\n\n".to_vec()))
    );
    assert!(handle3.next_chunk().await.is_none());

    // Case 3: Stalled client (never polls next_chunk while out_tx fills to 64/64) still fires
    // deadline and delivers prioritized StreamCancel to the node without hanging.
    let (_ah4, asig4) = abort_channel();
    let _stalled_handle = hub
        .dispatch_stream(
            tenant_a,
            "local/timeout:8b",
            Dialect::OpenAi,
            br#"{"model":"local/timeout:8b"}"#.to_vec(),
            None,
            asig4,
        )
        .await
        .expect("open stalled-client stream");
    let req_id_4 = _stalled_handle.request_id().to_owned();
    assert!(matches!(
        recv_frame(&mut ws).await,
        TunnelFrame::StreamOpen { .. }
    ));
    for _ in 0..70 {
        send_frame(
            &mut ws,
            &TunnelFrame::StreamChunk {
                request_id: req_id_4.clone(),
                chunk: b"data: {\"tok\":9}\n\n".to_vec(),
            },
        )
        .await;
    }
    let cancel_frame = tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            match recv_frame(&mut ws).await {
                TunnelFrame::Heartbeat { seq, .. } => {
                    send_frame(&mut ws, &TunnelFrame::HeartbeatAck { seq }).await;
                }
                other => break other,
            }
        }
    })
    .await
    .expect("stalled client must still trigger StreamCancel on timeout");
    assert_eq!(
        cancel_frame,
        TunnelFrame::StreamCancel {
            request_id: req_id_4
        }
    );
}
