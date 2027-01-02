//! Offline loopback TCP HTTP/1.1 + mTLS WSS E2E and chaos tests for `kairem-gateway::server`
//! (`I-01`..`I-03`, `I-05`..`I-09`, `I-11`, `I-12`, `I-17`).

#![forbid(unsafe_code)]

use std::net::SocketAddr;
use std::process::Command;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

use futures_util::{SinkExt, StreamExt};
use kairem_gateway::abort::AbortSignal;
use kairem_gateway::pipeline::codec_for;
use kairem_gateway::routing::GatewayRouter;
use kairem_gateway::server::{
    GatewayHttpServer, GatewayRuntime, GatewayServerConfig, StreamUsageReport, UpstreamBody,
    UpstreamClient, UpstreamRequest, UpstreamResponse, spawn_tunnel_listener,
};
use kairem_gateway::tunnel::{NodeTunnelHub, build_mtls_server_config};
use kairem_ir::tunnel::{LocalBackendKind, LocalModelSpec, TunnelFrame};
use kairem_ir::{Dialect, FinishReason, ProtocolCodec, StreamEvent, Usage};
use kairem_profiles::{
    CircuitBreakerPolicy, CompiledPolicy, HardBudgetCap, RetryPolicy, RoutingRule, SpendMode,
};
use kairem_registry::{
    Capabilities, CostTier, EndpointQuota, ModelEndpoint, ModelPricing, ModelRegistry,
};
use kairem_router::{PrefixAffinityKey, Router, RouterHandle, RoutingSnapshot};
use kairem_security::auth::{ActiveKey, Authenticator};
use kairem_security::node_auth::{
    ClientCertFingerprint, NodeAuthenticator, NodeCredentialRecord, NodeScope,
};
use kairem_security::{Uuid, Zeroizing};
use kairem_sse::{SseDecoder, encode_sse_event};
use kairem_storage::lua::{BudgetSnapshot, DEFAULT_LEASE_TTL_MS, InMemoryQuotaStore, QuotaStore};
use kairem_storage::outbox::{InMemorySettlementOutbox, SettlementOutbox};
use kairem_storage::redis::TenantNamespace;
use rcgen::{
    BasicConstraints, Certificate, CertificateParams, ExtendedKeyUsagePurpose, IsCa, KeyPair,
    KeyUsagePurpose,
};
use rustls::{ClientConfig, RootCertStore};
use rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Notify, mpsc, oneshot, watch};
use tokio::time::timeout;
use tokio_rustls::{TlsAcceptor, TlsConnector};
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::{Error as WsError, Message};

const API_KEY: &str = "krm_live_s6_server_chaos_secret_key";
const BASE_NOW_MS: u64 = 1_750_000_000_000;

fn tenant_uuid() -> Uuid {
    Uuid::from_u128(0x5600_0001)
}

fn tenant_ns() -> TenantNamespace {
    TenantNamespace::try_new(tenant_uuid().into_bytes()).expect("non-nil tenant")
}

fn build_auth() -> Arc<Authenticator> {
    let pepper = Zeroizing::new([0x56u8; 32]);
    let seeder = Authenticator::new(pepper.clone(), []).expect("seeder");
    let key = ActiveKey::new(
        seeder.digest(API_KEY.as_bytes()),
        tenant_uuid(),
        Uuid::from_u128(1),
    )
    .expect("active key");
    Arc::new(Authenticator::new(pepper, [key]).expect("authenticator"))
}

fn make_endpoint(
    provider: &str,
    key: &str,
    canonical_model: &str,
    dialect: Dialect,
    tier: CostTier,
) -> ModelEndpoint {
    ModelEndpoint {
        provider_id: provider.to_owned(),
        key_id: key.to_owned(),
        canonical_model: canonical_model.to_owned(),
        upstream_model: format!("{provider}/{canonical_model}"),
        dialect,
        cost_tier: tier,
        tenant_owner: None,
        weight: 100,
        capabilities: Capabilities {
            tools: true,
            vision: true,
            structured_json: true,
            max_context_tokens: 128_000,
        },
        pricing: if tier == CostTier::Tier2Paid {
            ModelPricing {
                input_micro_usd_per_1k: 1_000,
                output_micro_usd_per_1k: 2_000,
            }
        } else {
            ModelPricing::default()
        },
        quota: EndpointQuota {
            rpm: 1_000,
            tpm: 1_000_000,
            rpd: 100_000,
        },
    }
}

fn make_policy(model: &str, spend_mode: SpendMode, cap_micro_usd: Option<u64>) -> CompiledPolicy {
    CompiledPolicy::compile_rules(vec![RoutingRule {
        name: format!("rule-{model}"),
        canonical_model: model.to_owned(),
        priority: 1,
        spend_mode,
        hard_budget_cap: cap_micro_usd.map(|c| HardBudgetCap::try_new(c).expect("cap")),
        retry: RetryPolicy::try_new(2, 5, 20).expect("retry"),
        breaker: CircuitBreakerPolicy::try_new(3, 5_000, 1).expect("breaker"),
        preferred_providers: Vec::new(),
    }])
    .expect("compile policy")
}

fn test_server_config() -> GatewayServerConfig {
    let mut cfg = GatewayServerConfig::default();
    cfg.bind_addr = "127.0.0.1:0".parse().unwrap();
    cfg.reconcile_interval_ms = 10;
    cfg.shutdown_timeout_ms = 10_000;
    cfg
}

struct ParsedHttpResponse {
    status: u16,
    headers: String,
    body: Vec<u8>,
}

async fn send_http(addr: SocketAddr, raw_request: &[u8]) -> ParsedHttpResponse {
    let mut sock = TcpStream::connect(addr).await.expect("connect server");
    sock.write_all(raw_request).await.expect("write request");
    sock.flush().await.expect("flush request");

    let mut raw = Vec::new();
    timeout(Duration::from_secs(10), sock.read_to_end(&mut raw))
        .await
        .expect("read response timeout")
        .expect("read response");

    let header_end = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .expect("response header delimiter");
    let header_text = std::str::from_utf8(&raw[..header_end]).expect("utf8 headers");
    let status = header_text
        .lines()
        .next()
        .expect("status line")
        .split_whitespace()
        .nth(1)
        .expect("status token")
        .parse::<u16>()
        .expect("numeric status");

    ParsedHttpResponse {
        status,
        headers: header_text.to_owned(),
        body: raw[header_end + 4..].to_vec(),
    }
}

fn post_request(path: &str, auth_header: Option<(&str, &str)>, body: &[u8]) -> Vec<u8> {
    let mut out = format!(
        "POST {path} HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {}\r\n",
        body.len()
    );
    if let Some((k, v)) = auth_header {
        out.push_str(&format!("{k}: {v}\r\n"));
    }
    out.push_str("\r\n");
    let mut bytes = out.into_bytes();
    bytes.extend_from_slice(body);
    bytes
}

// ============================================================================
// Test 1: /healthz and /readyz with simulated Redis outage & recovery
// ============================================================================

#[derive(Clone, Default)]
struct MockOpenAiUpstream;

impl UpstreamClient for MockOpenAiUpstream {
    async fn invoke(
        &self,
        req: UpstreamRequest,
        _abort: AbortSignal,
    ) -> Result<UpstreamResponse, u16> {
        if req.stream {
            let (tx, rx) = mpsc::channel(8);
            let (done_tx, done_rx) = oneshot::channel();
            let model = req.canonical_model.clone();
            tokio::spawn(async move {
                let events = [
                    StreamEvent::MessageStart {
                        id: String::from("chatcmpl-stream-1"),
                        model,
                    },
                    StreamEvent::TextDelta {
                        text: String::from("Hello 🌊"),
                    },
                    StreamEvent::Usage {
                        usage: Usage {
                            prompt_tokens: 12,
                            completion_tokens: 5,
                            total_tokens: 17,
                            reasoning_tokens: None,
                            cache_read_tokens: None,
                        },
                    },
                    StreamEvent::Done {
                        finish_reason: FinishReason::Stop,
                    },
                ];
                let codec = codec_for(Dialect::OpenAi);
                for ev in &events {
                    for (name, data) in codec.encode_stream_event(ev).expect("encode stream") {
                        let frame = encode_sse_event(name, &data).expect("encode sse");
                        if tx.send(frame).await.is_err() {
                            return;
                        }
                    }
                }
                let _ = tx
                    .send(encode_sse_event(None, "[DONE]").expect("done"))
                    .await;
                let _ = done_tx.send(StreamUsageReport {
                    actual_prompt_tokens: 12,
                    actual_output_tokens: 5,
                    error_status: None,
                });
            });
            return Ok(UpstreamResponse {
                status: 200,
                body: UpstreamBody::Stream {
                    chunks: rx,
                    completion: Some(done_rx),
                },
            });
        }

        // Fast-path OpenAI unary echo checks that unknown vendor fields survived untouched.
        if req.ingress_dialect == Dialect::OpenAi && req.egress_dialect == Dialect::OpenAi {
            let body = br#"{"id":"chatcmpl-fast","object":"chat.completion","model":"gpt-4o","choices":[{"index":0,"message":{"role":"assistant","content":"fast-ok"},"finish_reason":"stop"}],"usage":{"prompt_tokens":10,"completion_tokens":4,"total_tokens":14},"x_vendor_meta":{"preserved":true}}"#.to_vec();
            return Ok(UpstreamResponse {
                status: 200,
                body: UpstreamBody::Unary {
                    body,
                    actual_prompt_tokens: 10,
                    actual_output_tokens: 4,
                },
            });
        }

        // Cross-dialect upstream responds in OpenAI wire format.
        let parsed: serde_json::Value =
            serde_json::from_slice(&req.payload).expect("translated openai json");
        assert!(parsed.get("messages").is_some(), "expected OpenAI messages");
        let body = r#"{"id":"chatcmpl-x","object":"chat.completion","model":"gpt-4o","choices":[{"index":0,"message":{"role":"assistant","content":"translated-ok 🌊"},"finish_reason":"stop"}],"usage":{"prompt_tokens":15,"completion_tokens":6,"total_tokens":21}}"#.as_bytes().to_vec();
        Ok(UpstreamResponse {
            status: 200,
            body: UpstreamBody::Unary {
                body,
                actual_prompt_tokens: 15,
                actual_output_tokens: 6,
            },
        })
    }
}

#[tokio::test]
async fn healthz_and_readyz_flip_503_during_store_outage_and_recover() {
    let store = InMemoryQuotaStore::new();
    let mut reg = ModelRegistry::new();
    reg.register(make_endpoint(
        "openai",
        "free-1",
        "gpt-4o",
        Dialect::OpenAi,
        CostTier::Tier1Free,
    ))
    .unwrap();
    let router = GatewayRouter::new(
        Router::with_virtual_clock(
            RouterHandle::new(RoutingSnapshot::new(
                make_policy("gpt-4o", SpendMode::StrictFree, None),
                reg,
            )),
            store.clone(),
        ),
        PrefixAffinityKey::new([0x11; 32]),
    );
    let runtime = Arc::new(GatewayRuntime::new(
        test_server_config(),
        router,
        build_auth(),
        Arc::new(MockOpenAiUpstream),
    ));

    let server = GatewayHttpServer::bind(runtime).await.expect("bind");
    let addr = server.local_addr();
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let task = tokio::spawn(server.serve(shutdown_rx));

    // Healthy state: /healthz -> 200, /readyz -> 200.
    let h = send_http(addr, b"GET /healthz HTTP/1.1\r\nHost: localhost\r\n\r\n").await;
    assert_eq!(h.status, 200);
    assert_eq!(h.body, br#"{"status":"ok"}"#);

    let r1 = send_http(addr, b"GET /readyz HTTP/1.1\r\nHost: localhost\r\n\r\n").await;
    assert_eq!(r1.status, 200);
    assert_eq!(r1.body, br#"{"status":"ready"}"#);

    // Simulated Redis outage: /healthz still 200, /readyz flips fail-closed to 503.
    store.set_unavailable(true);
    let h2 = send_http(addr, b"GET /healthz HTTP/1.1\r\nHost: localhost\r\n\r\n").await;
    assert_eq!(h2.status, 200);

    let r2 = send_http(addr, b"GET /readyz HTTP/1.1\r\nHost: localhost\r\n\r\n").await;
    assert_eq!(r2.status, 503);
    assert_eq!(r2.body, br#"{"status":"unavailable"}"#);

    // Recovery: /readyz flips back to 200.
    store.set_unavailable(false);
    let r3 = send_http(addr, b"GET /readyz HTTP/1.1\r\nHost: localhost\r\n\r\n").await;
    assert_eq!(r3.status, 200);
    assert_eq!(r3.body, br#"{"status":"ready"}"#);

    let _ = shutdown_tx.send(true);
    task.await.expect("join").expect("clean serve");
}

// ============================================================================
// Test 2: Authenticated multi-dialect HTTP requests + SSE + 401 redaction
// ============================================================================

#[tokio::test]
async fn multi_dialect_http_unary_and_streaming_with_redacted_auth_boundary() {
    let store = InMemoryQuotaStore::new();
    let mut reg = ModelRegistry::new();
    reg.register(make_endpoint(
        "openai",
        "free-1",
        "gpt-4o",
        Dialect::OpenAi,
        CostTier::Tier1Free,
    ))
    .unwrap();
    let router = GatewayRouter::new(
        Router::with_virtual_clock(
            RouterHandle::new(RoutingSnapshot::new(
                make_policy("gpt-4o", SpendMode::StrictFree, None),
                reg,
            )),
            store,
        ),
        PrefixAffinityKey::new([0x22; 32]),
    );
    let runtime = Arc::new(GatewayRuntime::new(
        test_server_config(),
        router,
        build_auth(),
        Arc::new(MockOpenAiUpstream),
    ));

    let server = GatewayHttpServer::bind(runtime).await.expect("bind");
    let addr = server.local_addr();
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let task = tokio::spawn(server.serve(shutdown_rx));

    // 1. Unauthenticated and bad API key requests fail closed with 401 and redacted body.
    let bad_token = "krm_live_WRONG_SECRET_DO_NOT_ECHO_999";
    let unauth = send_http(
        addr,
        &post_request(
            "/v1/chat/completions",
            None,
            br#"{"model":"gpt-4o","messages":[{"role":"user","content":"hi"}]}"#,
        ),
    )
    .await;
    assert_eq!(unauth.status, 401);
    assert_eq!(unauth.body, br#"{"error":"unauthorized"}"#);

    let bad_auth = send_http(
        addr,
        &post_request(
            "/v1/chat/completions",
            Some(("Authorization", &format!("Bearer {bad_token}"))),
            br#"{"model":"gpt-4o","messages":[{"role":"user","content":"hi"}]}"#,
        ),
    )
    .await;
    assert_eq!(bad_auth.status, 401);
    let bad_body_str = std::str::from_utf8(&bad_auth.body).unwrap();
    assert_eq!(bad_body_str, r#"{"error":"unauthorized"}"#);
    assert!(!bad_body_str.contains(bad_token));

    // 2. OpenAI fast-path unary (preserves vendor fields).
    let bearer = format!("Bearer {API_KEY}");
    let oai_resp = send_http(
        addr,
        &post_request(
            "/v1/chat/completions",
            Some(("Authorization", &bearer)),
            br#"{"model":"gpt-4o","messages":[{"role":"user","content":"hi"}],"x_vendor_flag":123}"#,
        ),
    )
    .await;
    assert_eq!(oai_resp.status, 200);
    let oai_json: serde_json::Value = serde_json::from_slice(&oai_resp.body).unwrap();
    assert_eq!(oai_json["x_vendor_meta"]["preserved"], true);

    // 3. Anthropic unary ingress -> OpenAI upstream -> Anthropic response (using x-api-key).
    let anth_resp = send_http(
        addr,
        &post_request(
            "/v1/messages",
            Some(("x-api-key", API_KEY)),
            br#"{"model":"gpt-4o","max_tokens":128,"messages":[{"role":"user","content":"hi"}]}"#,
        ),
    )
    .await;
    assert_eq!(anth_resp.status, 200);
    let anth_json: serde_json::Value = serde_json::from_slice(&anth_resp.body).unwrap();
    assert_eq!(anth_json["type"], "message");
    assert_eq!(anth_json["content"][0]["text"], "translated-ok 🌊");

    // 4. Anthropic SSE streaming ingress -> OpenAI SSE upstream -> Anthropic SSE stream.
    let anth_stream = send_http(
        addr,
        &post_request(
            "/v1/messages",
            Some(("x-api-key", API_KEY)),
            br#"{"model":"gpt-4o","max_tokens":128,"stream":true,"messages":[{"role":"user","content":"hi"}]}"#,
        ),
    )
    .await;
    assert_eq!(anth_stream.status, 200);
    assert!(anth_stream.headers.contains("text/event-stream"));
    let mut dec = SseDecoder::new();
    let mut anth_events = Vec::new();
    for frame in dec.feed(&anth_stream.body).expect("anth sse") {
        anth_events.extend(
            codec_for(Dialect::Anthropic)
                .decode_stream_event(frame.event.as_deref(), frame.data.as_bytes())
                .expect("decode anth event"),
        );
    }
    assert!(anth_events.iter().any(|ev| matches!(
        ev,
        StreamEvent::TextDelta { text } if text == "Hello 🌊"
    )));
    assert!(
        anth_events
            .iter()
            .any(|ev| matches!(ev, StreamEvent::Done { .. }))
    );

    // 5. Ollama unary & streaming ingress -> OpenAI upstream -> Ollama response & NDJSON stream.
    let ollama_resp = send_http(
        addr,
        &post_request(
            "/api/chat",
            Some(("Authorization", &bearer)),
            br#"{"model":"gpt-4o","stream":false,"messages":[{"role":"user","content":"hi"}]}"#,
        ),
    )
    .await;
    assert_eq!(ollama_resp.status, 200);
    let ollama_json: serde_json::Value = serde_json::from_slice(&ollama_resp.body).unwrap();
    assert_eq!(ollama_json["message"]["content"], "translated-ok 🌊");

    let ollama_stream = send_http(
        addr,
        &post_request(
            "/api/chat",
            Some(("Authorization", &bearer)),
            br#"{"model":"gpt-4o","stream":true,"messages":[{"role":"user","content":"hi"}]}"#,
        ),
    )
    .await;
    assert_eq!(ollama_stream.status, 200);
    assert!(ollama_stream.headers.contains("application/x-ndjson"));
    let ndjson_text = std::str::from_utf8(&ollama_stream.body).unwrap();
    assert!(ndjson_text.contains("Hello 🌊"));
    assert!(ndjson_text.contains(r#""done":true"#));

    // 6. Gemini unary ingress via x-goog-api-key with model in path.
    let gem_resp = send_http(
        addr,
        &post_request(
            "/v1beta/models/gpt-4o:generateContent",
            Some(("x-goog-api-key", API_KEY)),
            br#"{"contents":[{"role":"user","parts":[{"text":"hi"}]}]}"#,
        ),
    )
    .await;
    assert_eq!(gem_resp.status, 200);
    let gem_json: serde_json::Value = serde_json::from_slice(&gem_resp.body).unwrap();
    assert_eq!(
        gem_json["candidates"][0]["content"]["parts"][0]["text"],
        "translated-ok 🌊"
    );

    let _ = shutdown_tx.send(true);
    task.await.expect("join").expect("clean serve");
}

// ============================================================================
// Test 3: Client TCP disconnect mid-stream -> <50ms abort + lease settle/release
// ============================================================================

#[derive(Clone)]
struct HangingStreamUpstream {
    emit_first_chunk: bool,
    upstream_started: Arc<Notify>,
    upstream_aborted: Arc<Notify>,
    aborted_flag: Arc<AtomicBool>,
    emitted_chunks: Arc<AtomicUsize>,
}

impl UpstreamClient for HangingStreamUpstream {
    async fn invoke(
        &self,
        _req: UpstreamRequest,
        mut abort: AbortSignal,
    ) -> Result<UpstreamResponse, u16> {
        let (tx, rx) = mpsc::channel(4);
        let started = Arc::clone(&self.upstream_started);
        let aborted = Arc::clone(&self.upstream_aborted);
        let aborted_flag = Arc::clone(&self.aborted_flag);
        let emitted = Arc::clone(&self.emitted_chunks);
        let emit_first = self.emit_first_chunk;

        tokio::spawn(async move {
            started.notify_one();
            if emit_first {
                emitted.fetch_add(1, Ordering::SeqCst);
                let first = b"data: {\"id\":\"1\",\"model\":\"gpt-4o\",\"choices\":[{\"delta\":{\"content\":\"chunk-1\"}}]}\n\n".to_vec();
                if tx.send(first).await.is_err() {
                    aborted_flag.store(true, Ordering::SeqCst);
                    aborted.notify_waiters();
                    return;
                }
            }
            abort.cancelled().await;
            aborted_flag.store(true, Ordering::SeqCst);
            aborted.notify_waiters();
            drop(tx);
        });

        Ok(UpstreamResponse {
            status: 200,
            body: UpstreamBody::Stream {
                chunks: rx,
                completion: None,
            },
        })
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn client_tcp_disconnect_mid_stream_aborts_upstream_under_50ms_and_settles_reservation() {
    let store = InMemoryQuotaStore::new();
    let mut reg = ModelRegistry::new();
    reg.register(make_endpoint(
        "openai",
        "paid-1",
        "gpt-4o",
        Dialect::OpenAi,
        CostTier::Tier2Paid,
    ))
    .unwrap();
    let router = GatewayRouter::new(
        Router::with_virtual_clock(
            RouterHandle::new(RoutingSnapshot::new(
                make_policy("gpt-4o", SpendMode::PaidOnly, Some(50_000)),
                reg,
            )),
            store.clone(),
        ),
        PrefixAffinityKey::new([0x33; 32]),
    );

    let upstream = Arc::new(HangingStreamUpstream {
        emit_first_chunk: true,
        upstream_started: Arc::new(Notify::new()),
        upstream_aborted: Arc::new(Notify::new()),
        aborted_flag: Arc::new(AtomicBool::new(false)),
        emitted_chunks: Arc::new(AtomicUsize::new(0)),
    });
    let runtime = Arc::new(GatewayRuntime::new(
        test_server_config(),
        router,
        build_auth(),
        Arc::clone(&upstream),
    ));

    let server = GatewayHttpServer::bind(runtime).await.expect("bind");
    let addr = server.local_addr();
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let server_task = tokio::spawn(server.serve(shutdown_rx));

    // Open real TCP connection and send paid streaming request.
    let mut client = TcpStream::connect(addr).await.expect("connect");
    let bearer = format!("Bearer {API_KEY}");
    let req = post_request(
        "/v1/chat/completions",
        Some(("Authorization", &bearer)),
        br#"{"model":"gpt-4o","max_tokens":500,"stream":true,"messages":[{"role":"user","content":"stream"}]}"#,
    );
    client.write_all(&req).await.expect("write");
    client.flush().await.expect("flush");

    // Read headers + first SSE chunk from the gateway so first byte is emitted.
    let mut received = Vec::new();
    let mut buf = [0u8; 512];
    timeout(Duration::from_secs(2), async {
        loop {
            let n = client.read(&mut buf).await.expect("read");
            assert!(n > 0, "server closed prematurely");
            received.extend_from_slice(&buf[..n]);
            if received.windows(b"chunk-1".len()).any(|w| w == b"chunk-1") {
                break;
            }
        }
    })
    .await
    .expect("must receive first SSE chunk");

    // Mid-flight paid reservation is active before disconnect.
    let inflight = store.budget_snapshot(tenant_ns()).await.unwrap();
    assert!(inflight.reserved_micro_usd > 0);
    let expected_reserved = inflight.reserved_micro_usd;

    // Register and enable Notify BEFORE dropping client or checking aborted_flag to prevent lost wakeups.
    let aborted_notified = upstream.upstream_aborted.notified();
    tokio::pin!(aborted_notified);
    aborted_notified.as_mut().enable();

    // Abruptly close client TCP socket -> upstream must abort within <50ms (I-08)!
    let started = Instant::now();
    drop(client);

    if !upstream.aborted_flag.load(Ordering::SeqCst) {
        timeout(Duration::from_millis(50), aborted_notified)
            .await
            .expect("I-08 violated: client TCP disconnect must abort upstream within 50ms");
    }
    let elapsed = started.elapsed();
    assert!(
        elapsed < Duration::from_millis(50),
        "I-08 violated: abort took {elapsed:?}"
    );
    assert_eq!(upstream.emitted_chunks.load(Ordering::SeqCst), 1);

    // Post-first-byte disconnect settles the paid reservation conservatively (reserved -> 0, spent == reserved, I-17).
    timeout(Duration::from_secs(2), async {
        loop {
            let snap = store.budget_snapshot(tenant_ns()).await.unwrap();
            if snap.reserved_micro_usd == 0 {
                assert_eq!(snap.spent_micro_usd, expected_reserved);
                break;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("router must settle reservation promptly after disconnect");

    let _ = shutdown_tx.send(true);
    server_task.await.expect("join").expect("clean serve");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn client_tcp_disconnect_before_first_byte_releases_paid_reservation_to_zero() {
    let store = InMemoryQuotaStore::new();
    let mut reg = ModelRegistry::new();
    reg.register(make_endpoint(
        "openai",
        "paid-1",
        "gpt-4o",
        Dialect::OpenAi,
        CostTier::Tier2Paid,
    ))
    .unwrap();
    let router = GatewayRouter::new(
        Router::with_virtual_clock(
            RouterHandle::new(RoutingSnapshot::new(
                make_policy("gpt-4o", SpendMode::PaidOnly, Some(50_000)),
                reg,
            )),
            store.clone(),
        ),
        PrefixAffinityKey::new([0x34; 32]),
    );

    let upstream = Arc::new(HangingStreamUpstream {
        emit_first_chunk: false,
        upstream_started: Arc::new(Notify::new()),
        upstream_aborted: Arc::new(Notify::new()),
        aborted_flag: Arc::new(AtomicBool::new(false)),
        emitted_chunks: Arc::new(AtomicUsize::new(0)),
    });
    let runtime = Arc::new(GatewayRuntime::new(
        test_server_config(),
        router,
        build_auth(),
        Arc::clone(&upstream),
    ));

    let server = GatewayHttpServer::bind(runtime).await.expect("bind");
    let addr = server.local_addr();
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let server_task = tokio::spawn(server.serve(shutdown_rx));

    let mut client = TcpStream::connect(addr).await.expect("connect");
    let bearer = format!("Bearer {API_KEY}");
    let req = post_request(
        "/v1/chat/completions",
        Some(("Authorization", &bearer)),
        br#"{"model":"gpt-4o","max_tokens":500,"stream":true,"messages":[{"role":"user","content":"wait"}]}"#,
    );
    client.write_all(&req).await.expect("write");
    client.flush().await.expect("flush");

    timeout(Duration::from_secs(2), upstream.upstream_started.notified())
        .await
        .expect("upstream started");
    assert!(
        store
            .budget_snapshot(tenant_ns())
            .await
            .unwrap()
            .reserved_micro_usd
            > 0
    );

    let aborted_notified = upstream.upstream_aborted.notified();
    tokio::pin!(aborted_notified);
    aborted_notified.as_mut().enable();

    let started = Instant::now();
    drop(client);
    if !upstream.aborted_flag.load(Ordering::SeqCst) {
        timeout(Duration::from_millis(50), aborted_notified)
            .await
            .expect("pre-first-byte disconnect must abort upstream within 50ms");
    }
    assert!(started.elapsed() < Duration::from_millis(50));

    // Pre-first-byte disconnect releases full paid reservation back to 0 spend & 0 reserved.
    timeout(Duration::from_secs(2), async {
        loop {
            let snap = store.budget_snapshot(tenant_ns()).await.unwrap();
            if snap.reserved_micro_usd == 0 {
                assert_eq!(snap.spent_micro_usd, 0);
                break;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("reservation must release to 0");

    let _ = shutdown_tx.send(true);
    server_task.await.expect("join").expect("clean serve");
}

// ============================================================================
// Test 4: Chaos Redis Outage Past Lease TTL (300s) -> Auto-Reconciled Outbox
// ============================================================================

#[derive(Clone)]
struct ChaosOutageOnSettleUpstream {
    store: InMemoryQuotaStore,
    prompt_tokens: u64,
    output_tokens: u64,
}

impl UpstreamClient for ChaosOutageOnSettleUpstream {
    async fn invoke(
        &self,
        _req: UpstreamRequest,
        _abort: AbortSignal,
    ) -> Result<UpstreamResponse, u16> {
        // Paid upstream call succeeds, then Redis suffers an outage right before settlement!
        self.store.set_unavailable(true);
        let body = br#"{"id":"chatcmpl-paid","object":"chat.completion","model":"gpt-4o","choices":[{"index":0,"message":{"role":"assistant","content":"paid-ok"},"finish_reason":"stop"}],"usage":{"prompt_tokens":1000,"completion_tokens":250,"total_tokens":1250}}"#.to_vec();
        Ok(UpstreamResponse {
            status: 200,
            body: UpstreamBody::Unary {
                body,
                actual_prompt_tokens: self.prompt_tokens,
                actual_output_tokens: self.output_tokens,
            },
        })
    }
}

#[tokio::test]
async fn chaos_redis_outage_past_lease_ttl_auto_reconciles_exact_spend_via_outbox() {
    let store = InMemoryQuotaStore::new();
    let outbox = Arc::new(InMemorySettlementOutbox::new());
    let virtual_clock = Arc::new(AtomicU64::new(BASE_NOW_MS));

    let mut reg = ModelRegistry::new();
    reg.register(make_endpoint(
        "openai",
        "paid-1",
        "gpt-4o",
        Dialect::OpenAi,
        CostTier::Tier2Paid,
    ))
    .unwrap();
    // Pricing: input = 1_000 micro-USD / 1k, output = 2_000 micro-USD / 1k.
    // Actual usage: 1_000 prompt (1_000 micro-USD) + 250 output (500 micro-USD) = 1_500 micro-USD.
    let expected_actual_micro_usd = 1_500_u64;

    let router = GatewayRouter::new(
        Router::with_virtual_clock(
            RouterHandle::new(RoutingSnapshot::new(
                make_policy("gpt-4o", SpendMode::PaidOnly, Some(50_000)),
                reg,
            )),
            store.clone(),
        )
        .with_settlement_outbox(Arc::clone(&outbox)),
        PrefixAffinityKey::new([0x44; 32]),
    );

    let clock_ref = Arc::clone(&virtual_clock);
    let runtime = Arc::new(
        GatewayRuntime::new(
            test_server_config(),
            router,
            build_auth(),
            Arc::new(ChaosOutageOnSettleUpstream {
                store: store.clone(),
                prompt_tokens: 1_000,
                output_tokens: 250,
            }),
        )
        .with_outbox(Arc::clone(&outbox) as Arc<dyn SettlementOutbox>)
        .with_clock(Arc::new(move || clock_ref.load(Ordering::SeqCst))),
    );

    let server = GatewayHttpServer::bind(runtime).await.expect("bind");
    let addr = server.local_addr();
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let server_task = tokio::spawn(server.serve(shutdown_rx));

    // 1. Paid request succeeds upstream -> Redis outage hits during settlement -> 503 + outbox entry!
    let bearer = format!("Bearer {API_KEY}");
    let resp = send_http(
        addr,
        &post_request(
            "/v1/chat/completions",
            Some(("Authorization", &bearer)),
            br#"{"model":"gpt-4o","max_tokens":500,"messages":[{"role":"user","content":"bill me"}]}"#,
        ),
    )
    .await;
    assert_eq!(resp.status, 503);
    assert_eq!(resp.body, br#"{"error":"service_unavailable"}"#);
    assert_eq!(
        outbox.pending_count(tenant_ns()),
        1,
        "failed paid settlement must be persisted to SettlementOutbox"
    );

    // Readiness fails closed while Redis is down.
    let ready_down = send_http(addr, b"GET /readyz HTTP/1.1\r\nHost: localhost\r\n\r\n").await;
    assert_eq!(ready_down.status, 503);

    // 2. Advance virtual clock well past DEFAULT_LEASE_TTL_MS (300s -> +360s).
    virtual_clock.fetch_add(DEFAULT_LEASE_TTL_MS + 60_000, Ordering::SeqCst);

    // 3. Redis recovers: background reconciler automatically drains outbox and records exact spend!
    store.set_unavailable(false);
    timeout(Duration::from_secs(2), async {
        loop {
            if outbox.pending_count(tenant_ns()) == 0 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("background reconciler must automatically drain outbox after Redis recovery");

    let snap = store.budget_snapshot(tenant_ns()).await.unwrap();
    assert_eq!(
        snap,
        BudgetSnapshot {
            spent_micro_usd: expected_actual_micro_usd,
            reserved_micro_usd: 0,
        },
        "I-17: exact paid spend must be recorded even after outage exceeded 300s lease TTL"
    );

    let ready_up = send_http(addr, b"GET /readyz HTTP/1.1\r\nHost: localhost\r\n\r\n").await;
    assert_eq!(ready_up.status, 200);

    let _ = shutdown_tx.send(true);
    server_task.await.expect("join").expect("clean serve");
}

// ============================================================================
// Test 5: Graceful Shutdown drains in-flight request and rejects new connects
// ============================================================================

#[derive(Clone)]
struct GatedUpstream {
    entered: Arc<Notify>,
    release: Arc<Notify>,
}

impl UpstreamClient for GatedUpstream {
    async fn invoke(
        &self,
        _req: UpstreamRequest,
        _abort: AbortSignal,
    ) -> Result<UpstreamResponse, u16> {
        self.entered.notify_one();
        self.release.notified().await;
        let body = br#"{"id":"chatcmpl-drain","object":"chat.completion","model":"gpt-4o","choices":[{"index":0,"message":{"role":"assistant","content":"drained-cleanly"},"finish_reason":"stop"}],"usage":{"prompt_tokens":5,"completion_tokens":3,"total_tokens":8}}"#.to_vec();
        Ok(UpstreamResponse {
            status: 200,
            body: UpstreamBody::Unary {
                body,
                actual_prompt_tokens: 5,
                actual_output_tokens: 3,
            },
        })
    }
}

#[tokio::test]
async fn graceful_shutdown_drains_inflight_request_and_rejects_new_connections() {
    let store = InMemoryQuotaStore::new();
    let mut reg = ModelRegistry::new();
    reg.register(make_endpoint(
        "openai",
        "free-1",
        "gpt-4o",
        Dialect::OpenAi,
        CostTier::Tier1Free,
    ))
    .unwrap();
    let router = GatewayRouter::new(
        Router::with_virtual_clock(
            RouterHandle::new(RoutingSnapshot::new(
                make_policy("gpt-4o", SpendMode::StrictFree, None),
                reg,
            )),
            store,
        ),
        PrefixAffinityKey::new([0x55; 32]),
    );

    let upstream = Arc::new(GatedUpstream {
        entered: Arc::new(Notify::new()),
        release: Arc::new(Notify::new()),
    });
    let runtime = Arc::new(GatewayRuntime::new(
        test_server_config(),
        router,
        build_auth(),
        Arc::clone(&upstream),
    ));

    let server = GatewayHttpServer::bind(runtime).await.expect("bind");
    let addr = server.local_addr();
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let server_task = tokio::spawn(server.serve(shutdown_rx));

    // Launch in-flight request and wait until it enters upstream.
    let entered = upstream.entered.notified();
    tokio::pin!(entered);
    entered.as_mut().enable();

    let bearer = format!("Bearer {API_KEY}");
    let req_bytes = post_request(
        "/v1/chat/completions",
        Some(("Authorization", &bearer)),
        br#"{"model":"gpt-4o","messages":[{"role":"user","content":"drain"}]}"#,
    );
    let inflight_task = tokio::spawn(async move { send_http(addr, &req_bytes).await });

    timeout(Duration::from_secs(2), entered)
        .await
        .expect("in-flight request entered upstream");

    // Trigger graceful shutdown -> listener drops immediately, rejecting new connections.
    // Note: Windows loopback TCP SYN retries take ~2.05s before returning WSAECONNREFUSED,
    // so allow up to 6s while still completing in <5ms on Linux.
    let _ = shutdown_tx.send(true);
    timeout(Duration::from_secs(6), async {
        loop {
            match TcpStream::connect(addr).await {
                Err(_) => break,
                Ok(_) => tokio::time::sleep(Duration::from_millis(5)).await,
            }
        }
    })
    .await
    .expect("new connections must be rejected after shutdown trigger");

    // Release the in-flight request and confirm it completes cleanly before server exits.
    upstream.release.notify_one();
    let resp = timeout(Duration::from_secs(2), inflight_task)
        .await
        .expect("in-flight response timeout")
        .expect("join inflight");
    assert_eq!(resp.status, 200);
    assert!(
        std::str::from_utf8(&resp.body)
            .unwrap()
            .contains("drained-cleanly")
    );

    timeout(Duration::from_secs(2), server_task)
        .await
        .expect("server exit timeout")
        .expect("join server")
        .expect("clean server shutdown");
}

// ============================================================================
// Test 6: mTLS WSS Tunnel Listener Chaos (connect, drop, reconnect, revoke)
// ============================================================================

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

        Self {
            ca_der: CertificateDer::from(ca_cert.der().to_vec()),
            server_der: CertificateDer::from(server_cert.der().to_vec()),
            server_key: PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(server_key.serialize_der())),
            ca_cert,
            ca_key,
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
        let fingerprint = ClientCertFingerprint::from_der(cert_der.as_ref()).expect("fp");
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
        .expect("mtls config");
        TlsAcceptor::from(cfg)
    }

    fn connector(&self, client: &ClientCertBundle) -> TlsConnector {
        #[allow(deprecated)]
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let mut roots = RootCertStore::empty();
        roots.add(self.ca_der.clone()).expect("add ca");
        let cfg = ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .expect("tls versions")
            .with_root_certificates(roots)
            .with_client_auth_cert(vec![client.cert_der.clone()], client.key_der.clone_key())
            .expect("client auth");
        TlsConnector::from(Arc::new(cfg))
    }
}

type ClientWs = tokio_tungstenite::WebSocketStream<tokio_rustls::client::TlsStream<TcpStream>>;

async fn connect_tunnel_node(
    addr: SocketAddr,
    pki: &TestPki,
    cert: &ClientCertBundle,
    token: &str,
) -> Result<ClientWs, WsError> {
    let tcp = TcpStream::connect(addr).await.expect("tcp connect");
    let tls = pki
        .connector(cert)
        .connect(ServerName::try_from("localhost").unwrap(), tcp)
        .await
        .expect("tls connect");
    let mut req = format!("wss://localhost:{}/v1/node/tunnel", addr.port())
        .into_client_request()
        .expect("ws req");
    req.headers_mut().insert(
        "authorization",
        format!("Bearer {token}").parse().expect("auth hdr"),
    );
    let (ws, _) = tokio_tungstenite::client_async(req, tls).await?;
    Ok(ws)
}

async fn recv_tunnel_frame(ws: &mut ClientWs) -> Option<TunnelFrame> {
    loop {
        let next = timeout(Duration::from_secs(2), ws.next()).await.ok()??;
        match next {
            Ok(Message::Binary(bytes)) => {
                return Some(TunnelFrame::decode_bytes(bytes.as_slice()).expect("decode frame"));
            }
            Ok(Message::Close(_)) | Err(_) => return None,
            Ok(_) => continue,
        }
    }
}

#[tokio::test]
async fn mtls_wss_tunnel_listener_chaos_disconnect_reconnect_and_revoke() {
    let pki = TestPki::generate();
    let cert = pki.issue_client("node-chaos-1");
    let node_id = Uuid::from_u128(0xABCD_0001);
    let tenant_id = tenant_uuid();
    let token = "krm_node_mtls_chaos_token_1";

    let mut node_auth =
        NodeAuthenticator::new(Zeroizing::new([0x77u8; 32]), std::iter::empty()).expect("auth");
    let digest = node_auth.digest(token.as_bytes());
    let scope = NodeScope::inference_only(vec![String::from("llama3.2")]).expect("scope");
    let record = NodeCredentialRecord::new(
        digest,
        node_id,
        tenant_id,
        cert.fingerprint,
        BASE_NOW_MS,
        BASE_NOW_MS + 3_600_000,
        scope,
    )
    .expect("record");
    node_auth.register(record).expect("register");

    let hub = Arc::new(
        NodeTunnelHub::new(
            Arc::new(RwLock::new(node_auth)),
            PrefixAffinityKey::new([0x88; 32]),
        )
        .with_clock(Arc::new(|| BASE_NOW_MS + 1_000)),
    );

    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().unwrap();
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let listener_task = spawn_tunnel_listener(
        listener,
        pki.acceptor(),
        Arc::clone(&hub),
        Duration::from_secs(2),
        shutdown_rx,
    );

    let model_spec = LocalModelSpec {
        model_id: String::from("llama3.2"),
        backend: LocalBackendKind::Ollama,
        max_context_tokens: 32_768,
        supports_tools: true,
        supports_vision: false,
        supports_structured_json: true,
    };

    // 1. Connect, register models, verify active.
    let mut ws1 = connect_tunnel_node(addr, &pki, &cert, token)
        .await
        .expect("initial mtls ws connect");
    ws1.send(Message::Binary(
        TunnelFrame::RegisterModels {
            models: vec![model_spec.clone()],
        }
        .encode_bytes()
        .unwrap()
        .into(),
    ))
    .await
    .expect("send register");

    timeout(Duration::from_secs(2), async {
        loop {
            let nodes = hub.active_nodes_for_tenant(tenant_id);
            if nodes.len() == 1 && nodes[0].0 == node_id && nodes[0].1.len() == 1 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("node registered and active");

    // 2. Abruptly drop TCP socket and verify hub cleans up session.
    drop(ws1);
    timeout(Duration::from_secs(2), async {
        loop {
            if hub.active_nodes_for_tenant(tenant_id).is_empty() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("abrupt drop cleans up session");

    // 3. Reconnect cleanly and re-register.
    let mut ws2 = connect_tunnel_node(addr, &pki, &cert, token)
        .await
        .expect("clean reconnect");
    ws2.send(Message::Binary(
        TunnelFrame::RegisterModels {
            models: vec![model_spec],
        }
        .encode_bytes()
        .unwrap()
        .into(),
    ))
    .await
    .expect("send register after reconnect");

    timeout(Duration::from_secs(2), async {
        loop {
            let nodes = hub.active_nodes_for_tenant(tenant_id);
            if nodes.len() == 1 && nodes[0].0 == node_id && nodes[0].1.len() == 1 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("reconnected node active");

    // 4. Revoke node -> receives TunnelFrame::Revoke immediately and closes session; reconnect fails!
    assert!(hub.revoke_node(node_id, "chaos-revoked").await);
    let mut saw_revoke = false;
    while let Some(frame) = recv_tunnel_frame(&mut ws2).await {
        if let TunnelFrame::Revoke { reason } = frame {
            assert_eq!(reason, "chaos-revoked");
            saw_revoke = true;
            break;
        }
    }
    assert!(saw_revoke, "client must receive TunnelFrame::Revoke");
    assert!(hub.active_nodes_for_tenant(tenant_id).is_empty());

    let rejected = connect_tunnel_node(addr, &pki, &cert, token).await;
    assert!(
        rejected.is_err(),
        "revoked node must be rejected on reconnect"
    );

    // 5. Shutdown tunnel listener cleanly.
    let _ = shutdown_tx.send(true);
    timeout(Duration::from_secs(2), listener_task)
        .await
        .expect("tunnel listener shutdown timeout")
        .expect("join tunnel listener");
}

// ============================================================================
// Regression Test 8: Empty stream pre-first-byte error failover & zero spend
// ============================================================================

#[derive(Clone)]
struct EmptyStreamFailoverUpstream {
    primary_hits: Arc<AtomicUsize>,
    backup_hits: Arc<AtomicUsize>,
}

impl UpstreamClient for EmptyStreamFailoverUpstream {
    async fn invoke(
        &self,
        req: UpstreamRequest,
        _abort: AbortSignal,
    ) -> Result<UpstreamResponse, u16> {
        if req.provider_id == "primary" {
            self.primary_hits.fetch_add(1, Ordering::SeqCst);
            let (tx, rx) = mpsc::channel(1);
            let (done_tx, done_rx) = oneshot::channel();
            drop(tx);
            let _ = done_tx.send(StreamUsageReport {
                actual_prompt_tokens: 0,
                actual_output_tokens: 0,
                error_status: Some(503),
            });
            return Ok(UpstreamResponse {
                status: 200,
                body: UpstreamBody::Stream {
                    chunks: rx,
                    completion: Some(done_rx),
                },
            });
        }
        self.backup_hits.fetch_add(1, Ordering::SeqCst);
        let (tx, rx) = mpsc::channel(4);
        let (done_tx, done_rx) = oneshot::channel();
        tokio::spawn(async move {
            let _ = tx
                .send(
                    b"data: {\"id\":\"bk-1\",\"model\":\"gpt-4o\",\"choices\":[{\"delta\":{\"content\":\"backup-ok\"}}]}\n\ndata: [DONE]\n\n"
                        .to_vec(),
                )
                .await;
            let _ = done_tx.send(StreamUsageReport {
                actual_prompt_tokens: 10,
                actual_output_tokens: 4,
                error_status: None,
            });
        });
        Ok(UpstreamResponse {
            status: 200,
            body: UpstreamBody::Stream {
                chunks: rx,
                completion: Some(done_rx),
            },
        })
    }
}

#[tokio::test]
async fn empty_stream_error_fails_over_without_emitting_200_or_tripping_latch() {
    // Part A: Primary returns empty stream with completion error_status=503 -> fails over to backup cleanly!
    let store = InMemoryQuotaStore::new();
    let mut primary = make_endpoint(
        "primary",
        "k1",
        "gpt-4o",
        Dialect::OpenAi,
        CostTier::Tier1Free,
    );
    primary.weight = 200;
    let mut backup = make_endpoint(
        "backup",
        "k2",
        "gpt-4o",
        Dialect::OpenAi,
        CostTier::Tier1Free,
    );
    backup.weight = 100;
    let mut reg = ModelRegistry::new();
    reg.register(primary).unwrap();
    reg.register(backup).unwrap();

    let upstream = Arc::new(EmptyStreamFailoverUpstream {
        primary_hits: Arc::new(AtomicUsize::new(0)),
        backup_hits: Arc::new(AtomicUsize::new(0)),
    });
    let router = GatewayRouter::new(
        Router::with_virtual_clock(
            RouterHandle::new(RoutingSnapshot::new(
                make_policy("gpt-4o", SpendMode::StrictFree, None),
                reg,
            )),
            store,
        ),
        PrefixAffinityKey::new([0x61; 32]),
    );
    let runtime = Arc::new(GatewayRuntime::new(
        test_server_config(),
        router,
        build_auth(),
        Arc::clone(&upstream),
    ));

    let server = GatewayHttpServer::bind(runtime).await.expect("bind");
    let addr = server.local_addr();
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let server_task = tokio::spawn(server.serve(shutdown_rx));

    let bearer = format!("Bearer {API_KEY}");
    let resp = send_http(
        addr,
        &post_request(
            "/v1/chat/completions",
            Some(("Authorization", &bearer)),
            br#"{"model":"gpt-4o","stream":true,"messages":[{"role":"user","content":"retry me"}]}"#,
        ),
    )
    .await;
    assert_eq!(resp.status, 200);
    assert!(
        std::str::from_utf8(&resp.body)
            .unwrap()
            .contains("backup-ok")
    );
    assert_eq!(upstream.primary_hits.load(Ordering::SeqCst), 1);
    assert_eq!(upstream.backup_hits.load(Ordering::SeqCst), 1);

    let _ = shutdown_tx.send(true);
    server_task.await.expect("join").expect("clean serve");

    // Part B: Single paid endpoint returns empty stream with error_status=503 -> returns 503 (never 200) and 0 spend!
    let paid_store = InMemoryQuotaStore::new();
    let mut paid_reg = ModelRegistry::new();
    paid_reg
        .register(make_endpoint(
            "primary",
            "paid-1",
            "gpt-4o",
            Dialect::OpenAi,
            CostTier::Tier2Paid,
        ))
        .unwrap();
    let paid_upstream = Arc::new(EmptyStreamFailoverUpstream {
        primary_hits: Arc::new(AtomicUsize::new(0)),
        backup_hits: Arc::new(AtomicUsize::new(0)),
    });
    let paid_router = GatewayRouter::new(
        Router::with_virtual_clock(
            RouterHandle::new(RoutingSnapshot::new(
                make_policy("gpt-4o", SpendMode::PaidOnly, Some(50_000)),
                paid_reg,
            )),
            paid_store.clone(),
        ),
        PrefixAffinityKey::new([0x62; 32]),
    );
    let paid_runtime = Arc::new(GatewayRuntime::new(
        test_server_config(),
        paid_router,
        build_auth(),
        paid_upstream,
    ));

    let paid_server = GatewayHttpServer::bind(paid_runtime).await.expect("bind");
    let paid_addr = paid_server.local_addr();
    let (paid_tx, paid_rx) = watch::channel(false);
    let paid_task = tokio::spawn(paid_server.serve(paid_rx));

    let err_resp = send_http(
        paid_addr,
        &post_request(
            "/v1/chat/completions",
            Some(("Authorization", &bearer)),
            br#"{"model":"gpt-4o","stream":true,"messages":[{"role":"user","content":"fail"}]}"#,
        ),
    )
    .await;
    assert_eq!(err_resp.status, 503);
    assert_eq!(err_resp.body, br#"{"error":"service_unavailable"}"#);
    assert_eq!(
        paid_store.budget_snapshot(tenant_ns()).await.unwrap(),
        BudgetSnapshot {
            spent_micro_usd: 0,
            reserved_micro_usd: 0,
        }
    );

    let _ = paid_tx.send(true);
    paid_task.await.expect("join").expect("clean serve");
}

// ============================================================================
// Regression Test 9: Strict HTTP/1.1 framing, limits, and error status codes
// ============================================================================

#[tokio::test]
async fn http_framing_validation_and_error_status_codes() {
    let store = InMemoryQuotaStore::new();
    let mut reg = ModelRegistry::new();
    reg.register(make_endpoint(
        "openai",
        "free-1",
        "gpt-4o",
        Dialect::OpenAi,
        CostTier::Tier1Free,
    ))
    .unwrap();
    let router = GatewayRouter::new(
        Router::with_virtual_clock(
            RouterHandle::new(RoutingSnapshot::new(
                make_policy("gpt-4o", SpendMode::StrictFree, None),
                reg,
            )),
            store,
        ),
        PrefixAffinityKey::new([0x63; 32]),
    );

    let mut cfg = test_server_config();
    cfg.max_header_bytes = 512;
    cfg.max_body_bytes = 256;

    let runtime = Arc::new(GatewayRuntime::new(
        cfg,
        router,
        build_auth(),
        Arc::new(MockOpenAiUpstream),
    ));

    let server = GatewayHttpServer::bind(runtime).await.expect("bind");
    let addr = server.local_addr();
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let server_task = tokio::spawn(server.serve(shutdown_rx));

    // 1. Valid Transfer-Encoding: chunked succeeds with 200 OK.
    let body = br#"{"model":"gpt-4o","messages":[{"role":"user","content":"chunked"}]}"#;
    let chunked_req = format!(
        "POST /v1/chat/completions HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {API_KEY}\r\nTransfer-Encoding: chunked\r\n\r\n{:x}\r\n{}\r\n0\r\n\r\n",
        body.len(),
        std::str::from_utf8(body).unwrap()
    );
    let ok = send_http(addr, chunked_req.as_bytes()).await;
    assert_eq!(ok.status, 200);

    // 2. Unsupported Transfer-Encoding: gzip, chunked rejected with 501 Not Implemented.
    let bad_te = format!(
        "POST /v1/chat/completions HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {API_KEY}\r\nTransfer-Encoding: gzip, chunked\r\n\r\n0\r\n\r\n"
    );
    let r_te = send_http(addr, bad_te.as_bytes()).await;
    assert_eq!(r_te.status, 501);

    // 3. Duplicate Transfer-Encoding rejected with 400 Bad Request.
    let dup_te = format!(
        "POST /v1/chat/completions HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {API_KEY}\r\nTransfer-Encoding: chunked\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n"
    );
    let r_dup = send_http(addr, dup_te.as_bytes()).await;
    assert_eq!(r_dup.status, 400);

    // 4. Leading '+' in Content-Length rejected with 400 Bad Request.
    let plus_cl = format!(
        "POST /v1/chat/completions HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {API_KEY}\r\nContent-Length: +10\r\n\r\n0123456789"
    );
    let r_plus = send_http(addr, plus_cl.as_bytes()).await;
    assert_eq!(r_plus.status, 400);

    // 5. Unknown path -> 404 Not Found; wrong HTTP method -> 405 Method Not Allowed.
    let r_404 = send_http(
        addr,
        b"GET /does-not-exist HTTP/1.1\r\nHost: localhost\r\n\r\n",
    )
    .await;
    assert_eq!(r_404.status, 404);

    let r_405 = send_http(
        addr,
        b"GET /v1/chat/completions HTTP/1.1\r\nHost: localhost\r\n\r\n",
    )
    .await;
    assert_eq!(r_405.status, 405);

    // 6. Body exceeding max_body_bytes (256) -> 413 Payload Too Large.
    let big_body = vec![b'a'; 300];
    let bearer = format!("Bearer {API_KEY}");
    let r_413 = send_http(
        addr,
        &post_request(
            "/v1/chat/completions",
            Some(("Authorization", &bearer)),
            &big_body,
        ),
    )
    .await;
    assert_eq!(r_413.status, 413);

    // 7. Header block exceeding max_header_bytes (512) -> 431 Request Header Fields Too Large.
    let big_hdr = format!(
        "GET /healthz HTTP/1.1\r\nHost: localhost\r\nX-Pad: {}\r\n\r\n",
        "x".repeat(600)
    );
    let r_431 = send_http(addr, big_hdr.as_bytes()).await;
    assert_eq!(r_431.status, 431);

    let _ = shutdown_tx.send(true);
    server_task.await.expect("join").expect("clean serve");
}

// ============================================================================
// Regression Test 10: Gemini :streamGenerateContent SSE over HTTP
// ============================================================================

#[tokio::test]
async fn gemini_stream_generate_content_over_http() {
    let store = InMemoryQuotaStore::new();
    let mut reg = ModelRegistry::new();
    reg.register(make_endpoint(
        "openai",
        "free-1",
        "gpt-4o",
        Dialect::OpenAi,
        CostTier::Tier1Free,
    ))
    .unwrap();
    let router = GatewayRouter::new(
        Router::with_virtual_clock(
            RouterHandle::new(RoutingSnapshot::new(
                make_policy("gpt-4o", SpendMode::StrictFree, None),
                reg,
            )),
            store,
        ),
        PrefixAffinityKey::new([0x64; 32]),
    );
    let runtime = Arc::new(GatewayRuntime::new(
        test_server_config(),
        router,
        build_auth(),
        Arc::new(MockOpenAiUpstream),
    ));

    let server = GatewayHttpServer::bind(runtime).await.expect("bind");
    let addr = server.local_addr();
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let server_task = tokio::spawn(server.serve(shutdown_rx));

    let resp = send_http(
        addr,
        &post_request(
            "/v1beta/models/gpt-4o:streamGenerateContent?alt=sse",
            Some(("x-goog-api-key", API_KEY)),
            br#"{"contents":[{"role":"user","parts":[{"text":"stream gemini"}]}]}"#,
        ),
    )
    .await;
    assert_eq!(resp.status, 200);
    assert!(resp.headers.contains("text/event-stream"));

    let mut dec = SseDecoder::new();
    let mut events = Vec::new();
    for frame in dec.feed(&resp.body).expect("gemini sse") {
        events.extend(
            codec_for(Dialect::Gemini)
                .decode_stream_event(frame.event.as_deref(), frame.data.as_bytes())
                .expect("decode gemini event"),
        );
    }
    if let Some(frame) = dec.finish().expect("gemini sse finish") {
        events.extend(
            codec_for(Dialect::Gemini)
                .decode_stream_event(frame.event.as_deref(), frame.data.as_bytes())
                .expect("decode gemini tail"),
        );
    }
    assert!(events.iter().any(|ev| matches!(
        ev,
        StreamEvent::TextDelta { text } if text == "Hello 🌊"
    )));
    assert!(events.iter().any(|ev| matches!(
        ev,
        StreamEvent::Done {
            finish_reason: FinishReason::Stop
        }
    )));

    let _ = shutdown_tx.send(true);
    server_task.await.expect("join").expect("clean serve");
}

// ============================================================================
// Regression Test 11: spawn_tunnel_listener TLS handshake timeout rejection
// ============================================================================

#[tokio::test]
async fn tunnel_listener_enforces_tls_handshake_timeout() {
    let pki = TestPki::generate();
    let cert = pki.issue_client("node-timeout-1");
    let node_id = Uuid::from_u128(0xABCD_0002);
    let tenant_id = tenant_uuid();
    let token = "krm_node_mtls_timeout_token";

    let mut node_auth =
        NodeAuthenticator::new(Zeroizing::new([0x78u8; 32]), std::iter::empty()).expect("auth");
    let digest = node_auth.digest(token.as_bytes());
    let scope = NodeScope::inference_only(vec![String::from("llama3.2")]).expect("scope");
    let record = NodeCredentialRecord::new(
        digest,
        node_id,
        tenant_id,
        cert.fingerprint,
        BASE_NOW_MS,
        BASE_NOW_MS + 3_600_000,
        scope,
    )
    .expect("record");
    node_auth.register(record).expect("register");

    let hub = Arc::new(
        NodeTunnelHub::new(
            Arc::new(RwLock::new(node_auth)),
            PrefixAffinityKey::new([0x89; 32]),
        )
        .with_clock(Arc::new(|| BASE_NOW_MS + 1_000)),
    );

    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().unwrap();
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let listener_task = spawn_tunnel_listener(
        listener,
        pki.acceptor(),
        Arc::clone(&hub),
        Duration::from_millis(50),
        shutdown_rx,
    );

    // Connect raw TCP peer that stalls without sending a TLS ClientHello.
    let mut stalled = TcpStream::connect(addr).await.expect("stalled connect");

    // A legitimate mTLS client connecting concurrently must not be head-of-line blocked.
    let ws = connect_tunnel_node(addr, &pki, &cert, token)
        .await
        .expect("valid mtls client succeeds concurrently");

    // Stalled peer socket must be dropped/closed by the 50ms handshake timeout.
    let mut buf = [0u8; 16];
    let closed = timeout(Duration::from_secs(1), stalled.read(&mut buf))
        .await
        .expect("stalled TLS handshake must time out and close");
    assert!(matches!(closed, Ok(0) | Err(_)));

    drop(ws);
    let _ = shutdown_tx.send(true);
    timeout(Duration::from_secs(2), listener_task)
        .await
        .expect("listener exit")
        .expect("join listener");
}

// ============================================================================
// Test 7: kairem-gateway CLI --check-config / --version / --help redaction
// ============================================================================

#[test]
fn gateway_binary_cli_check_config_and_redaction() {
    let bin = env!("CARGO_BIN_EXE_kairem-gateway");

    let ver = Command::new(bin)
        .arg("--version")
        .output()
        .expect("version");
    assert!(ver.status.success());
    assert!(String::from_utf8_lossy(&ver.stdout).starts_with("kairem-gateway "));

    let help = Command::new(bin).arg("--help").output().expect("help");
    assert!(help.status.success());
    assert!(String::from_utf8_lossy(&help.stdout).contains("--check-config"));

    let valid = Command::new(bin)
        .arg("--check-config")
        .env_clear()
        .env("KAIREM_GATEWAY_BIND_ADDR", "127.0.0.1:8080")
        .env(
            "REDIS_URL",
            "redis://:ultra_secret_redis_token@127.0.0.1:6379/0",
        )
        .env(
            "DATABASE_URL",
            "postgres://kairem:ultra_secret_pg_token@127.0.0.1:5432/kairem",
        )
        .output()
        .expect("valid check-config");
    assert!(valid.status.success());
    let stdout = String::from_utf8_lossy(&valid.stdout);
    assert!(stdout.contains("kairem-gateway config ok"));
    assert!(!stdout.contains("ultra_secret_redis_token"));
    assert!(!stdout.contains("ultra_secret_pg_token"));

    let bad = Command::new(bin)
        .arg("--check-config")
        .env_clear()
        .env("REDIS_URL", "redis://:changeme-secret@127.0.0.1:6379/0")
        .env(
            "DATABASE_URL",
            "postgres://kairem:realpass@127.0.0.1:5432/kairem",
        )
        .output()
        .expect("placeholder check-config");
    assert!(!bad.status.success());
    let stderr = String::from_utf8_lossy(&bad.stderr);
    assert!(stderr.contains("REDIS_URL"));
    assert!(!stderr.contains("changeme-secret"));
}

#[tokio::test]
async fn gateway_runtime_inherits_router_outbox_for_readiness_and_background_reconciliation() {
    let store = InMemoryQuotaStore::new();
    let outbox = Arc::new(InMemorySettlementOutbox::new());
    let virtual_clock = Arc::new(AtomicU64::new(BASE_NOW_MS));

    let mut reg = ModelRegistry::new();
    reg.register(make_endpoint(
        "openai",
        "paid-1",
        "gpt-4o",
        Dialect::OpenAi,
        CostTier::Tier2Paid,
    ))
    .unwrap();

    // Wire outbox ONLY on Router (do NOT call GatewayRuntime::with_outbox):
    // GatewayRuntime must use Router::outbox() as the single source of truth!
    let router = GatewayRouter::new(
        Router::with_virtual_clock(
            RouterHandle::new(RoutingSnapshot::new(
                make_policy("gpt-4o", SpendMode::PaidOnly, Some(50_000)),
                reg,
            )),
            store.clone(),
        )
        .with_settlement_outbox(Arc::clone(&outbox)),
        PrefixAffinityKey::new([0x45; 32]),
    );

    struct ChaosBothOutageOnSettleUpstream {
        store: InMemoryQuotaStore,
        outbox: Arc<InMemorySettlementOutbox>,
        prompt_tokens: u64,
        output_tokens: u64,
    }

    impl UpstreamClient for ChaosBothOutageOnSettleUpstream {
        async fn invoke(
            &self,
            _req: UpstreamRequest,
            _abort: AbortSignal,
        ) -> Result<UpstreamResponse, u16> {
            // Paid upstream call succeeds, then BOTH Redis and outbox go down before settlement!
            self.store.set_unavailable(true);
            self.outbox.set_unavailable(true);
            let body = br#"{"id":"chatcmpl-paid","object":"chat.completion","model":"gpt-4o","choices":[{"index":0,"message":{"role":"assistant","content":"paid-ok"},"finish_reason":"stop"}],"usage":{"prompt_tokens":1000,"completion_tokens":250,"total_tokens":1250}}"#.to_vec();
            Ok(UpstreamResponse {
                status: 200,
                body: UpstreamBody::Unary {
                    body,
                    actual_prompt_tokens: self.prompt_tokens,
                    actual_output_tokens: self.output_tokens,
                },
            })
        }
    }

    let clock_ref = Arc::clone(&virtual_clock);
    let runtime = Arc::new(
        GatewayRuntime::new(
            test_server_config(),
            router,
            build_auth(),
            Arc::new(ChaosBothOutageOnSettleUpstream {
                store: store.clone(),
                outbox: Arc::clone(&outbox),
                prompt_tokens: 1_000,
                output_tokens: 250,
            }),
        )
        .with_clock(Arc::new(move || clock_ref.load(Ordering::SeqCst))),
    );
    assert!(runtime.outbox().is_some());

    let server = GatewayHttpServer::bind(Arc::clone(&runtime))
        .await
        .expect("bind");
    let addr = server.local_addr();
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let server_task = tokio::spawn(server.serve(shutdown_rx));

    // Initially healthy -> GET /readyz returns 200.
    let ready_init = send_http(addr, b"GET /readyz HTTP/1.1\r\nHost: localhost\r\n\r\n").await;
    assert_eq!(ready_init.status, 200);

    // Paid request hits both Redis outage and outbox outage during settlement -> 503 + spill buffer + degraded!
    let bearer = format!("Bearer {API_KEY}");
    let resp = send_http(
        addr,
        &post_request(
            "/v1/chat/completions",
            Some(("Authorization", &bearer)),
            br#"{"model":"gpt-4o","max_tokens":500,"messages":[{"role":"user","content":"bill me"}]}"#,
        ),
    )
    .await;
    assert_eq!(resp.status, 503);
    assert!(runtime.router().router().is_outbox_degraded());
    assert_eq!(runtime.router().router().outbox_spill_len(), 1);

    // Even after Redis recovers, GET /readyz MUST stay 503 while router's outbox is unavailable!
    store.set_unavailable(false);
    let ready_outbox_down =
        send_http(addr, b"GET /readyz HTTP/1.1\r\nHost: localhost\r\n\r\n").await;
    assert_eq!(ready_outbox_down.status, 503);

    // Recover outbox: background reconciler drains spill, reconciles 1_500 spent,
    // and clears outbox_degraded automatically!
    outbox.set_unavailable(false);
    timeout(Duration::from_secs(2), async {
        loop {
            if !runtime.router().router().is_outbox_degraded()
                && runtime.router().router().outbox_spill_len() == 0
                && outbox.pending_count(tenant_ns()) == 0
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("background reconciler must drain spill queue and clear degraded latch");

    let ready_up = send_http(addr, b"GET /readyz HTTP/1.1\r\nHost: localhost\r\n\r\n").await;
    assert_eq!(ready_up.status, 200);
    let snap = store.budget_snapshot(tenant_ns()).await.unwrap();
    assert_eq!(snap.spent_micro_usd, 1_500);
    assert_eq!(snap.reserved_micro_usd, 0);

    let _ = shutdown_tx.send(true);
    timeout(Duration::from_secs(2), server_task)
        .await
        .expect("server exit")
        .expect("join")
        .expect("serve ok");
}
