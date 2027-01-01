//! End-to-end loopback TCP/HTTP integration tests for authenticated gateway routing,
//! pre-first-byte failover, post-first-byte retry cutoff (`I-09`), and mid-flight client
//! disconnect abort + lease/probe release (`I-08`, `I-09`, `I-17`).

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use http::Request;
use http::header::AUTHORIZATION;
use kairem_gateway::abort::bridge_stream;
use kairem_gateway::pipeline::GatewayRoute;
use kairem_gateway::routing::{GatewayRouteError, GatewayRouter, GatewayRoutingInput};
use kairem_ir::Dialect;
use kairem_profiles::{
    CircuitBreakerPolicy, CompiledPolicy, HardBudgetCap, RetryPolicy, RoutingRule, SpendMode,
};
use kairem_registry::{
    Capabilities, CostTier, EndpointQuota, ModelEndpoint, ModelPricing, ModelRegistry,
    RequiredCapabilities,
};
use kairem_router::{PrefixAffinityKey, Router, RouterHandle, RoutingSnapshot, UpstreamOutcome};
use kairem_security::auth::{ActiveKey, Authenticator};
use kairem_security::{Uuid, Zeroizing};
use kairem_storage::lua::{InMemoryQuotaStore, QuotaStore};
use kairem_storage::redis::TenantNamespace;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Mutex, Notify};
use tokio::time::timeout;

const API_TOKEN: &str = "krm_live_http_e2e_tenant_token";
const UPSTREAM_HTTP_REQ: &[u8] =
    b"POST /v1/chat/completions HTTP/1.1\r\nHost: localhost\r\nContent-Length: 2\r\n\r\n{}";

fn tenant_id() -> Uuid {
    Uuid::from_u128(0xE2E0_0001)
}

fn tenant_ns() -> TenantNamespace {
    TenantNamespace::try_new(tenant_id().into_bytes()).expect("non-nil tenant")
}

fn build_auth() -> Authenticator {
    let pepper = Zeroizing::new([0xE2u8; 32]);
    let seeder = Authenticator::new(pepper.clone(), []).expect("seeder");
    let key = ActiveKey::new(
        seeder.digest(API_TOKEN.as_bytes()),
        tenant_id(),
        Uuid::from_u128(1),
    )
    .expect("active key");
    Authenticator::new(pepper, [key]).expect("authenticator")
}

fn authed_request() -> Request<()> {
    Request::builder()
        .uri("/v1/chat/completions")
        .header(AUTHORIZATION, format!("Bearer {API_TOKEN}"))
        .body(())
        .expect("http request")
}

fn make_endpoint(provider: &str, key: &str, tier: CostTier, weight: u32) -> ModelEndpoint {
    ModelEndpoint {
        provider_id: provider.to_owned(),
        key_id: key.to_owned(),
        canonical_model: "gpt-4o".to_owned(),
        upstream_model: format!("{provider}/gpt-4o"),
        dialect: Dialect::OpenAi,
        cost_tier: tier,
        tenant_owner: None,
        weight,
        capabilities: Capabilities {
            tools: true,
            vision: false,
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

fn make_input() -> GatewayRoutingInput<'static> {
    GatewayRoutingInput {
        canonical_model: "gpt-4o".to_owned(),
        required: RequiredCapabilities::default(),
        estimated_prompt_tokens: 1_000,
        max_output_tokens: 500,
        normalized_prefix: None,
        now_ms: 0,
        jitter_seed: 99,
    }
}

async fn connected_pair() -> (TcpStream, TcpStream) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let client = TcpStream::connect(listener.local_addr().unwrap())
        .await
        .unwrap();
    let (server, _) = listener.accept().await.unwrap();
    (client, server)
}

async fn read_http_request(socket: &mut TcpStream) {
    let mut buf = Vec::with_capacity(256);
    let mut tmp = [0u8; 256];
    loop {
        let n = socket.read(&mut tmp).await.unwrap();
        assert!(n > 0, "unexpected EOF while reading upstream request");
        buf.extend_from_slice(&tmp[..n]);
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            let body_start = pos + 4;
            if buf.len() >= body_start + 2 {
                return;
            }
        }
    }
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n").map(|p| p + 4)
}

fn parse_status_code(header_bytes: &[u8]) -> u16 {
    let line = std::str::from_utf8(header_bytes)
        .expect("utf8 status line")
        .lines()
        .next()
        .expect("status line");
    line.split_whitespace()
        .nth(1)
        .expect("status token")
        .parse::<u16>()
        .expect("numeric status")
}

#[tokio::test]
async fn pre_first_byte_loopback_http_failover() {
    let primary_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let primary_addr = primary_listener.local_addr().unwrap();
    let backup_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let backup_addr = backup_listener.local_addr().unwrap();

    let primary_hits = Arc::new(AtomicUsize::new(0));
    let backup_hits = Arc::new(AtomicUsize::new(0));

    let p_hits = Arc::clone(&primary_hits);
    let primary_srv = tokio::spawn(async move {
        let (mut sock, _) = primary_listener.accept().await.unwrap();
        p_hits.fetch_add(1, Ordering::SeqCst);
        read_http_request(&mut sock).await;
        sock.write_all(
            b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        )
        .await
        .unwrap();
        let _ = sock.shutdown().await;
    });

    let b_hits = Arc::clone(&backup_hits);
    let backup_response = b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nConnection: close\r\n\r\ndata: {\"id\":\"1\",\"choices\":[{\"delta\":{\"content\":\"hello\"}}]}\n\ndata: [DONE]\n\n";
    let backup_srv = tokio::spawn(async move {
        let (mut sock, _) = backup_listener.accept().await.unwrap();
        b_hits.fetch_add(1, Ordering::SeqCst);
        read_http_request(&mut sock).await;
        sock.write_all(backup_response).await.unwrap();
        let _ = sock.shutdown().await;
    });

    let mut reg = ModelRegistry::new();
    reg.register(make_endpoint("primary", "k1", CostTier::Tier1Free, 200))
        .unwrap();
    reg.register(make_endpoint("backup", "k2", CostTier::Tier1Free, 100))
        .unwrap();
    let policy = CompiledPolicy::compile_rules(vec![RoutingRule {
        name: "e2e-failover".to_owned(),
        canonical_model: "gpt-4o".to_owned(),
        priority: 1,
        spend_mode: SpendMode::StrictFree,
        hard_budget_cap: None,
        retry: RetryPolicy::try_new(3, 5, 20).unwrap(),
        breaker: CircuitBreakerPolicy::try_new(3, 5_000, 1).unwrap(),
        preferred_providers: Vec::new(),
    }])
    .unwrap();

    let gw = GatewayRouter::new(
        Router::new(
            RouterHandle::new(RoutingSnapshot::new(policy, reg)),
            InMemoryQuotaStore::new(),
        ),
        PrefixAffinityKey::new([0x11; 32]),
    );
    let auth = build_auth();
    let http_req = authed_request();
    let mut addrs: HashMap<&'static str, SocketAddr> = HashMap::new();
    addrs.insert("primary", primary_addr);
    addrs.insert("backup", backup_addr);

    let (mut client_sock, downstream_sock) = connected_pair().await;
    let downstream = Arc::new(Mutex::new(downstream_sock));

    let res = timeout(
        Duration::from_secs(5),
        gw.dispatch_http(&auth, &http_req, &make_input(), |target, latch| {
            let addr = addrs[target.endpoint.provider_id.as_str()];
            let downstream = Arc::clone(&downstream);
            async move {
                let mut upstream = TcpStream::connect(addr).await.unwrap();
                upstream.write_all(UPSTREAM_HTTP_REQ).await.unwrap();

                let mut header_buf = Vec::new();
                let mut tmp = [0u8; 512];
                let header_end = loop {
                    let n = upstream.read(&mut tmp).await.unwrap();
                    assert!(n > 0, "unexpected EOF before HTTP headers");
                    header_buf.extend_from_slice(&tmp[..n]);
                    if let Some(end) = find_header_end(&header_buf) {
                        break end;
                    }
                };
                let status = parse_status_code(&header_buf[..header_end]);
                if status != 200 {
                    // Pre-first-byte failure: zero bytes written to downstream, latch stays false!
                    assert!(!latch.was_emitted());
                    return UpstreamOutcome::Failed {
                        status,
                        first_byte_emitted: false,
                        actual_prompt_tokens: 0,
                        actual_output_tokens: 0,
                    };
                }

                // Write headers + initial body bytes to real downstream socket and flip latch.
                {
                    let mut ds = downstream.lock().await;
                    ds.write_all(&header_buf).await.unwrap();
                    latch.mark_emitted();
                    loop {
                        let n = upstream.read(&mut tmp).await.unwrap();
                        if n == 0 {
                            break;
                        }
                        ds.write_all(&tmp[..n]).await.unwrap();
                    }
                    ds.shutdown().await.unwrap();
                }

                UpstreamOutcome::Success {
                    value: "streamed-ok",
                    actual_prompt_tokens: 20,
                    actual_output_tokens: 10,
                }
            }
        }),
    )
    .await
    .expect("dispatch finishes cleanly")
    .expect("must fail over from primary 503 to backup 200");

    assert_eq!(res.provider_id, "backup");
    assert_eq!(res.attempts, 2);
    assert_eq!(primary_hits.load(Ordering::SeqCst), 1);
    assert_eq!(backup_hits.load(Ordering::SeqCst), 1);

    let mut received = Vec::new();
    client_sock.read_to_end(&mut received).await.unwrap();
    assert_eq!(received, backup_response);

    primary_srv.await.unwrap();
    backup_srv.await.unwrap();
}

#[tokio::test]
async fn post_first_byte_loopback_socket_cutoff_blocks_failover() {
    let primary_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let primary_addr = primary_listener.local_addr().unwrap();
    let backup_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let backup_addr = backup_listener.local_addr().unwrap();

    let primary_hits = Arc::new(AtomicUsize::new(0));
    let backup_hits = Arc::new(AtomicUsize::new(0));

    let partial_response = b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nConnection: close\r\n\r\ndata: {\"id\":\"1\",\"choices\":[{\"delta\":{\"content\":\"partial\"}}]}\n\n";
    let p_hits = Arc::clone(&primary_hits);
    let primary_srv = tokio::spawn(async move {
        let (mut sock, _) = primary_listener.accept().await.unwrap();
        p_hits.fetch_add(1, Ordering::SeqCst);
        read_http_request(&mut sock).await;
        sock.write_all(partial_response).await.unwrap();
        sock.flush().await.unwrap();
        // Abruptly drop TCP connection mid-stream without sending [DONE]!
        drop(sock);
    });

    let b_hits = Arc::clone(&backup_hits);
    let backup_srv = tokio::spawn(async move {
        if let Ok((_sock, _)) = backup_listener.accept().await {
            b_hits.fetch_add(1, Ordering::SeqCst);
        }
    });

    let mut reg = ModelRegistry::new();
    reg.register(make_endpoint("primary", "k1", CostTier::Tier1Free, 200))
        .unwrap();
    reg.register(make_endpoint("backup", "k2", CostTier::Tier1Free, 100))
        .unwrap();
    let policy = CompiledPolicy::compile_rules(vec![RoutingRule {
        name: "e2e-post-first-byte".to_owned(),
        canonical_model: "gpt-4o".to_owned(),
        priority: 1,
        spend_mode: SpendMode::StrictFree,
        hard_budget_cap: None,
        retry: RetryPolicy::try_new(3, 5, 20).unwrap(),
        breaker: CircuitBreakerPolicy::try_new(3, 5_000, 1).unwrap(),
        preferred_providers: Vec::new(),
    }])
    .unwrap();

    let gw = GatewayRouter::new(
        Router::new(
            RouterHandle::new(RoutingSnapshot::new(policy, reg)),
            InMemoryQuotaStore::new(),
        ),
        PrefixAffinityKey::new([0x22; 32]),
    );
    let auth = build_auth();
    let http_req = authed_request();
    let mut addrs: HashMap<&'static str, SocketAddr> = HashMap::new();
    addrs.insert("primary", primary_addr);
    addrs.insert("backup", backup_addr);

    let (mut client_sock, downstream_sock) = connected_pair().await;
    let downstream = Arc::new(Mutex::new(downstream_sock));

    let err = timeout(
        Duration::from_secs(5),
        gw.dispatch_http(&auth, &http_req, &make_input(), |target, latch| {
            let addr = addrs[target.endpoint.provider_id.as_str()];
            let downstream = Arc::clone(&downstream);
            async move {
                let mut upstream = TcpStream::connect(addr).await.unwrap();
                upstream.write_all(UPSTREAM_HTTP_REQ).await.unwrap();

                let mut collected = Vec::new();
                let mut tmp = [0u8; 512];
                loop {
                    let n = upstream.read(&mut tmp).await.unwrap();
                    if n == 0 {
                        break;
                    }
                    collected.extend_from_slice(&tmp[..n]);
                    let mut ds = downstream.lock().await;
                    ds.write_all(&tmp[..n]).await.unwrap();
                    // Flip FirstByteLatch strictly on actual downstream socket write!
                    latch.mark_emitted();
                }

                // Detect premature EOF (stream terminated without `[DONE]`).
                let has_done = collected.windows(b"[DONE]".len()).any(|w| w == b"[DONE]");
                assert!(!has_done);
                UpstreamOutcome::<&str>::Failed {
                    status: 502,
                    // Even if caller passes false here, FirstByteLatch enforces I-09 cutoff!
                    first_byte_emitted: false,
                    actual_prompt_tokens: 100,
                    actual_output_tokens: 5,
                }
            }
        }),
    )
    .await
    .expect("dispatch completes")
    .expect_err("must fail with 502 after first byte without failing over");

    assert_eq!(
        err,
        GatewayRouteError::UpstreamFailedAfterFirstByte {
            status: 502,
            alerts: Vec::new(),
        }
    );
    assert_eq!(err.status_code(), 502);
    assert_eq!(primary_hits.load(Ordering::SeqCst), 1);
    assert_eq!(
        backup_hits.load(Ordering::SeqCst),
        0,
        "I-09 violated: backup upstream must NEVER be contacted after first byte emitted"
    );

    // Downstream client received the partial first chunk bytes.
    drop(downstream);
    let mut received = Vec::new();
    client_sock.read_to_end(&mut received).await.unwrap();
    assert_eq!(received, partial_response);

    primary_srv.await.unwrap();
    backup_srv.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn client_disconnect_mid_flight_aborts_upstream_and_releases_paid_lease_and_half_open_probe()
{
    // Single paid key with exact 1-request budget cap (2_000 micro-USD) and 1 half-open probe slot.
    let mut reg = ModelRegistry::new();
    reg.register(make_endpoint(
        "paid-primary",
        "k1",
        CostTier::Tier2Paid,
        100,
    ))
    .unwrap();
    let policy = CompiledPolicy::compile_rules(vec![RoutingRule {
        name: "e2e-disconnect".to_owned(),
        canonical_model: "gpt-4o".to_owned(),
        priority: 1,
        spend_mode: SpendMode::PaidOnly,
        hard_budget_cap: Some(HardBudgetCap::try_new(2_000).unwrap()),
        retry: RetryPolicy::try_new(1, 5, 20).unwrap(),
        breaker: CircuitBreakerPolicy::try_new(1, 50, 1).unwrap(),
        preferred_providers: Vec::new(),
    }])
    .unwrap();

    let store = InMemoryQuotaStore::new();
    let gw = Arc::new(GatewayRouter::new(
        Router::new(
            RouterHandle::new(RoutingSnapshot::new(policy, reg)),
            store.clone(),
        ),
        PrefixAffinityKey::new([0x33; 32]),
    ));
    let auth = Arc::new(build_auth());

    // Step 1: Trip circuit breaker on the paid key (failure_threshold=1, cooldown=50ms).
    let trip_err = gw
        .dispatch_http(&auth, &authed_request(), &make_input(), |_, _| async {
            UpstreamOutcome::<&str>::Failed {
                status: 503,
                first_byte_emitted: false,
                actual_prompt_tokens: 0,
                actual_output_tokens: 0,
            }
        })
        .await
        .expect_err("503 trips breaker");
    assert_eq!(trip_err.status_code(), 503);

    // Wait for cooldown (50ms) to expire so the paid key enters half-open recovery.
    tokio::time::sleep(Duration::from_millis(65)).await;

    // Step 2: Hanging loopback upstream server.
    let hanging_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let hanging_addr = hanging_listener.local_addr().unwrap();
    let upstream_connected = Arc::new(Notify::new());
    let upstream_closed = Arc::new(Notify::new());
    let u_conn = Arc::clone(&upstream_connected);
    let u_closed = Arc::clone(&upstream_closed);

    let hanging_srv = tokio::spawn(async move {
        let (mut sock, _) = hanging_listener.accept().await.unwrap();
        read_http_request(&mut sock).await;
        u_conn.notify_one();
        // Hang until the gateway aborts and closes the upstream socket.
        let mut buf = [0u8; 16];
        let _ = sock.read(&mut buf).await;
        u_closed.notify_one();
    });

    // Step 3: Wire real downstream TCP socket + real ClientStream/AbortHandle + GatewayRouter::dispatch_http.
    let (client_sock, mut downstream_sock) = connected_pair().await;
    let gw_task = Arc::clone(&gw);
    let auth_task = Arc::clone(&auth);

    let request_task = tokio::spawn(async move {
        let req = authed_request();
        let input = make_input();
        let mut eof_buf = [0u8; 16];
        tokio::select! {
            res = gw_task.dispatch_http(&auth_task, &req, &input, move |_target, _latch| async move {
                let mut stream = bridge_stream(
                    GatewayRoute::direct(Dialect::OpenAi, Dialect::OpenAi),
                    4,
                    move |mut signal, tx| async move {
                        let _keep_tx = tx;
                        let mut upstream = TcpStream::connect(hanging_addr).await.unwrap();
                        upstream.write_all(UPSTREAM_HTTP_REQ).await.unwrap();
                        let mut read_buf = [0u8; 64];
                        tokio::select! {
                            biased;
                            () = signal.cancelled() => {
                                // Dropping `upstream` closes the TCP socket immediately.
                            }
                            _ = upstream.read(&mut read_buf) => {}
                        }
                        drop(_keep_tx);
                    },
                );
                let _ = stream.next_chunk().await;
                UpstreamOutcome::Success {
                    value: "never-reached",
                    actual_prompt_tokens: 0,
                    actual_output_tokens: 0,
                }
            }) => Some(res),
            _ = downstream_sock.read(&mut eof_buf) => {
                // Client disconnected: dropping the select branch drops both `ClientStream`
                // (firing AbortHandle -> aborting upstream <50ms) and `LeaseGuard`
                // (spawning `release_lease` to release reserved_micro_usd + half_open_inflight).
                None
            }
        }
    });

    // Wait until upstream has accepted the half-open paid request.
    timeout(Duration::from_secs(2), upstream_connected.notified())
        .await
        .expect("upstream must receive half-open request");

    let inflight_snap = store.budget_snapshot(tenant_ns()).await.unwrap();
    assert_eq!(
        inflight_snap.reserved_micro_usd, 2_000,
        "paid reservation must be active mid-flight"
    );

    // Drop the client TCP socket -> abort must propagate to upstream within < 50ms (I-08)!
    let started = Instant::now();
    drop(client_sock);
    timeout(Duration::from_millis(50), upstream_closed.notified())
        .await
        .expect("I-08 violated: client disconnect must abort upstream within 50ms");
    assert!(
        started.elapsed() < Duration::from_millis(50),
        "abort took {:?}",
        started.elapsed()
    );

    assert!(request_task.await.unwrap().is_none());
    hanging_srv.await.unwrap();

    // Wait briefly for LeaseGuard's spawned async release_lease to finish.
    timeout(Duration::from_millis(200), async {
        loop {
            let snap = store.budget_snapshot(tenant_ns()).await.unwrap();
            if snap.reserved_micro_usd == 0 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
    })
    .await
    .expect("LeaseGuard drop must release reserved_micro_usd to 0");

    let released_snap = store.budget_snapshot(tenant_ns()).await.unwrap();
    assert_eq!(released_snap.reserved_micro_usd, 0);
    assert_eq!(released_snap.spent_micro_usd, 0);

    // Step 4: Next request immediately leases the SAME half-open paid key (proving zero
    // reservation leak AND zero half-open probe deadlock!).
    let healthy_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let healthy_addr = healthy_listener.local_addr().unwrap();
    let healthy_srv = tokio::spawn(async move {
        let (mut sock, _) = healthy_listener.accept().await.unwrap();
        read_http_request(&mut sock).await;
        sock.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
            .await
            .unwrap();
    });

    let recovery = gw
        .dispatch_http(
            &auth,
            &authed_request(),
            &make_input(),
            |target, latch| async move {
                assert_eq!(target.reserved_micro_usd, 2_000);
                let mut upstream = TcpStream::connect(healthy_addr).await.unwrap();
                upstream.write_all(UPSTREAM_HTTP_REQ).await.unwrap();
                let mut resp = Vec::new();
                upstream.read_to_end(&mut resp).await.unwrap();
                latch.mark_emitted();
                assert!(resp.starts_with(b"HTTP/1.1 200 OK"));
                UpstreamOutcome::Success {
                    value: "recovered-cleanly",
                    actual_prompt_tokens: 500,
                    actual_output_tokens: 250,
                }
            },
        )
        .await
        .expect("next request must immediately lease the paid half-open key after disconnect");

    assert_eq!(recovery.value, "recovered-cleanly");
    assert_eq!(recovery.actual_micro_usd, 1_000);
    assert_eq!(recovery.refunded_micro_usd, 1_000);
    healthy_srv.await.unwrap();
}
