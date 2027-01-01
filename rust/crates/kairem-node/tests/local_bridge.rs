//! Loopback TCP integration tests for `kairem_node::local_bridge` (`I-01`, `I-08`, `I-11`).

#![forbid(unsafe_code)]

use std::time::{Duration, Instant};

use kairem_ir::Dialect;
use kairem_ir::tunnel::LocalBackendKind;
use kairem_node::config::{LocalBackendConfig, LocalBridgeTimeouts};
use kairem_node::local_bridge::{
    LocalBridgeError, stream_local_inference, stream_local_inference_with_timeouts,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::{mpsc, oneshot};

async fn read_http_request(socket: &mut tokio::net::TcpStream) -> String {
    let mut buf = Vec::new();
    let mut tmp = [0u8; 1024];
    loop {
        let n = socket.read(&mut tmp).await.expect("read request");
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&tmp[..n]);
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            let head = std::str::from_utf8(&buf[..pos]).expect("utf8 headers");
            let content_len = head
                .lines()
                .find_map(|line| {
                    let (k, v) = line.split_once(':')?;
                    if k.trim().eq_ignore_ascii_case("content-length") {
                        v.trim().parse::<usize>().ok()
                    } else {
                        None
                    }
                })
                .unwrap_or(0);
            let body_start = pos + 4;
            while buf.len() < body_start + content_len {
                let m = socket.read(&mut tmp).await.expect("read body");
                if m == 0 {
                    break;
                }
                buf.extend_from_slice(&tmp[..m]);
            }
            break;
        }
    }
    String::from_utf8(buf).expect("utf8 http request")
}

#[tokio::test]
async fn streams_chunked_ollama_ndjson_over_loopback_tcp() {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("local addr");

    let server = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.expect("accept");
        let req = read_http_request(&mut socket).await;
        assert!(req.starts_with("POST /local/api/chat HTTP/1.1\r\n"));
        assert!(req.contains(&format!("Host: 127.0.0.1:{}\r\n", addr.port())));
        assert!(req.ends_with(r#"{"model":"llama3.1:8b","stream":true}"#));

        let head = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Type: application/x-ndjson\r\n\r\n";
        socket.write_all(head.as_bytes()).await.expect("head");

        let chunk1 = "{\"message\":{\"content\":\"alpha\"}}\n";
        let chunk2 = "{\"message\":{\"content\":\" beta\"},\"done\":true}\n";
        for chunk in [chunk1, chunk2] {
            let wire = format!("{:x}\r\n{}\r\n", chunk.len(), chunk);
            socket.write_all(wire.as_bytes()).await.expect("chunk");
            socket.flush().await.expect("flush");
        }
        socket.write_all(b"0\r\n\r\n").await.expect("terminator");
        socket.flush().await.expect("flush end");
    });

    let backend = LocalBackendConfig::parse(
        LocalBackendKind::Ollama,
        &format!("http://127.0.0.1:{}/local/", addr.port()),
    )
    .expect("backend config");

    let (tx, mut rx) = mpsc::channel(8);
    let payload = br#"{"model":"llama3.1:8b","stream":true}"#;
    let res = stream_local_inference(&backend, Dialect::Ollama, payload, tx).await;
    assert_eq!(res, Ok(()));
    server.await.expect("server join");

    let mut out = Vec::new();
    while let Some(chunk) = rx.recv().await {
        out.extend_from_slice(&chunk);
    }
    assert_eq!(
        out,
        b"{\"message\":{\"content\":\"alpha\"}}\n{\"message\":{\"content\":\" beta\"},\"done\":true}\n"
    );
}

#[tokio::test]
async fn streams_openai_sse_content_length_and_eof_delimited() {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("local addr");

    let sse_body = concat!(
        "data: {\"id\":\"cmpl-1\",\"choices\":[{\"delta\":{\"content\":\"hi\"}}]}\n\n",
        "data: [DONE]\n\n"
    );

    let server = tokio::spawn(async move {
        // Request 1: Content-Length
        {
            let (mut socket, _) = listener.accept().await.expect("accept 1");
            let req = read_http_request(&mut socket).await;
            assert!(req.starts_with("POST /v1/chat/completions HTTP/1.1\r\n"));
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Length: {}\r\n\r\n{}",
                sse_body.len(),
                sse_body
            );
            socket.write_all(resp.as_bytes()).await.expect("write 1");
        }
        // Request 2: EOF-delimited streaming (Connection: close, no Content-Length)
        {
            let (mut socket, _) = listener.accept().await.expect("accept 2");
            let req = read_http_request(&mut socket).await;
            assert!(req.starts_with("POST /v1/chat/completions HTTP/1.1\r\n"));
            let head =
                "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nConnection: close\r\n\r\n";
            socket.write_all(head.as_bytes()).await.expect("head 2");
            socket.write_all(sse_body.as_bytes()).await.expect("body 2");
            socket.shutdown().await.expect("shutdown 2");
        }
    });

    let backend = LocalBackendConfig::parse(
        LocalBackendKind::OpenAiCompatible,
        &format!("http://127.0.0.1:{}", addr.port()),
    )
    .expect("backend");

    for _ in 0..2 {
        let (tx, mut rx) = mpsc::channel(8);
        let res = stream_local_inference(
            &backend,
            Dialect::OpenAi,
            br#"{"model":"qwen","stream":true}"#,
            tx,
        )
        .await;
        assert_eq!(res, Ok(()));
        let mut out = Vec::new();
        while let Some(c) = rx.recv().await {
            out.extend_from_slice(&c);
        }
        assert_eq!(out, sse_body.as_bytes());
    }
    server.await.expect("server join");
}

#[tokio::test]
async fn non_2xx_status_is_redacted_and_dialect_mismatch_never_connects() {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("local addr");

    let server = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.expect("accept");
        let _ = read_http_request(&mut socket).await;
        let resp = b"HTTP/1.1 429 Too Many Requests\r\nContent-Length: 31\r\n\r\nSENSITIVE_UPSTREAM_BODY_LEAK_99";
        socket.write_all(resp).await.expect("write");
    });

    let backend = LocalBackendConfig::parse(
        LocalBackendKind::Ollama,
        &format!("http://127.0.0.1:{}", addr.port()),
    )
    .expect("backend");

    // Dialect mismatch rejected before any TCP connection.
    let (tx_bad, _rx_bad) = mpsc::channel(2);
    assert_eq!(
        stream_local_inference(&backend, Dialect::OpenAi, b"{}", tx_bad).await,
        Err(LocalBridgeError::DialectMismatch)
    );

    let (tx, _rx) = mpsc::channel(2);
    let err = stream_local_inference(&backend, Dialect::Ollama, b"{}", tx)
        .await
        .unwrap_err();
    server.await.expect("server join");

    assert_eq!(err, LocalBridgeError::UpstreamStatus(429));
    assert!(!err.to_string().contains("SENSITIVE_UPSTREAM_BODY_LEAK_99"));
    assert!(!format!("{err:?}").contains("SENSITIVE_UPSTREAM_BODY_LEAK_99"));
}

#[tokio::test]
async fn dropping_bridge_future_closes_loopback_tcp_within_50ms() {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("local addr");
    let (started_tx, started_rx) = oneshot::channel::<()>();
    let (closed_tx, closed_rx) = oneshot::channel::<Instant>();

    let server = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.expect("accept");
        let _ = read_http_request(&mut socket).await;
        let head = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n";
        socket.write_all(head.as_bytes()).await.expect("head");
        let first = "5\r\nhello\r\n";
        socket
            .write_all(first.as_bytes())
            .await
            .expect("first chunk");
        socket.flush().await.expect("flush");
        let _ = started_tx.send(());

        // Wait for peer EOF/reset on the socket while periodically probing writes.
        let mut buf = [0u8; 64];
        loop {
            tokio::select! {
                res = socket.read(&mut buf) => {
                    match res {
                        Ok(0) | Err(_) => {
                            let _ = closed_tx.send(Instant::now());
                            break;
                        }
                        Ok(_) => {}
                    }
                }
                () = tokio::time::sleep(Duration::from_millis(5)) => {
                    if socket.write_all(b"1\r\n.\r\n").await.is_err() {
                        let _ = closed_tx.send(Instant::now());
                        break;
                    }
                }
            }
        }
    });

    let backend = LocalBackendConfig::parse(
        LocalBackendKind::Ollama,
        &format!("http://127.0.0.1:{}", addr.port()),
    )
    .expect("backend");

    let (tx, mut rx) = mpsc::channel(8);
    let bridge_task = tokio::spawn(async move {
        let _ = stream_local_inference(&backend, Dialect::Ollama, b"{}", tx).await;
    });

    started_rx.await.expect("stream started");
    let first_chunk = rx.recv().await.expect("first chunk");
    assert_eq!(first_chunk, b"hello");

    let drop_time = Instant::now();
    bridge_task.abort();
    let _ = bridge_task.await;

    let observed_close = tokio::time::timeout(Duration::from_millis(50), closed_rx)
        .await
        .expect("loopback TCP socket must close within 50ms of bridge abort")
        .expect("closed channel");
    assert!(
        observed_close.saturating_duration_since(drop_time) < Duration::from_millis(50),
        "TCP teardown exceeded 50ms SLA"
    );

    server.await.expect("server join");
}

#[tokio::test]
async fn stalled_headers_stalled_chunks_and_total_stream_deadlines_return_504_timeout() {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("local addr");

    let server = tokio::spawn(async move {
        // 1. Stalled response headers: read request, then hold socket open silently.
        {
            let (mut sock, _) = listener.accept().await.expect("accept 1");
            let _ = read_http_request(&mut sock).await;
            let mut drain = [0u8; 16];
            let _ = tokio::time::timeout(Duration::from_secs(2), sock.read(&mut drain)).await;
        }

        // 2. Stalled mid-stream chunked body: emit 1 chunk, then stall forever.
        {
            let (mut sock, _) = listener.accept().await.expect("accept 2");
            let _ = read_http_request(&mut sock).await;
            let _ = sock
                .write_all(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\npart1\r\n")
                .await;
            let _ = sock.flush().await;
            let mut drain = [0u8; 16];
            let _ = tokio::time::timeout(Duration::from_secs(2), sock.read(&mut drain)).await;
        }

        // 3. Stalled mid-stream Content-Length body: promise 100 bytes, send 5, then stall.
        {
            let (mut sock, _) = listener.accept().await.expect("accept 3");
            let _ = read_http_request(&mut sock).await;
            let _ = sock
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\nhello")
                .await;
            let _ = sock.flush().await;
            let mut drain = [0u8; 16];
            let _ = tokio::time::timeout(Duration::from_secs(2), sock.read(&mut drain)).await;
        }

        // 4. Stalled EOF-delimited body: send headers + 1 chunk, then stall without EOF.
        {
            let (mut sock, _) = listener.accept().await.expect("accept 4");
            let _ = read_http_request(&mut sock).await;
            let _ = sock
                .write_all(b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\nfirst")
                .await;
            let _ = sock.flush().await;
            let mut drain = [0u8; 16];
            let _ = tokio::time::timeout(Duration::from_secs(2), sock.read(&mut drain)).await;
        }

        // 5. Continuous trickle faster than chunk_idle_ms, stopped by total_stream_ms.
        {
            let (mut sock, _) = listener.accept().await.expect("accept 5");
            let _ = read_http_request(&mut sock).await;
            let _ = sock
                .write_all(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n")
                .await;
            for _ in 0..40 {
                if sock.write_all(b"1\r\nx\r\n").await.is_err() {
                    break;
                }
                let _ = sock.flush().await;
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        }
    });

    let backend = LocalBackendConfig::parse(
        LocalBackendKind::Ollama,
        &format!("http://127.0.0.1:{}", addr.port()),
    )
    .expect("backend");
    let timeouts = LocalBridgeTimeouts {
        connect_ms: 500,
        response_headers_ms: 70,
        chunk_idle_ms: 70,
        total_stream_ms: 180,
    };

    // Case 1: Stalled headers.
    let (tx1, _rx1) = mpsc::channel(4);
    let err1 = stream_local_inference_with_timeouts(
        &backend,
        Dialect::Ollama,
        br#"{"model":"llama3.1:8b"}"#,
        tx1,
        timeouts,
    )
    .await
    .unwrap_err();
    assert_eq!(err1, LocalBridgeError::Timeout);
    assert_eq!(err1.http_status(), 504);
    assert_eq!(err1.redacted_message(), "local backend timed out");

    // Case 2: Stalled chunked body.
    let (tx2, mut rx2) = mpsc::channel(4);
    let err2 = stream_local_inference_with_timeouts(
        &backend,
        Dialect::Ollama,
        br#"{"model":"llama3.1:8b"}"#,
        tx2,
        timeouts,
    )
    .await
    .unwrap_err();
    assert_eq!(err2, LocalBridgeError::Timeout);
    assert_eq!(rx2.recv().await, Some(b"part1".to_vec()));

    // Case 3: Stalled Content-Length body.
    let (tx3, mut rx3) = mpsc::channel(4);
    let err3 = stream_local_inference_with_timeouts(
        &backend,
        Dialect::Ollama,
        br#"{"model":"llama3.1:8b"}"#,
        tx3,
        timeouts,
    )
    .await
    .unwrap_err();
    assert_eq!(err3, LocalBridgeError::Timeout);
    assert_eq!(rx3.recv().await, Some(b"hello".to_vec()));

    // Case 4: Stalled EOF-delimited body.
    let (tx4, mut rx4) = mpsc::channel(4);
    let err4 = stream_local_inference_with_timeouts(
        &backend,
        Dialect::Ollama,
        br#"{"model":"llama3.1:8b"}"#,
        tx4,
        timeouts,
    )
    .await
    .unwrap_err();
    assert_eq!(err4, LocalBridgeError::Timeout);
    assert_eq!(rx4.recv().await, Some(b"first".to_vec()));

    // Case 5: Total stream deadline stops continuous trickle.
    let (tx5, mut rx5) = mpsc::channel(64);
    let started = Instant::now();
    let err5 = stream_local_inference_with_timeouts(
        &backend,
        Dialect::Ollama,
        br#"{"model":"llama3.1:8b"}"#,
        tx5,
        timeouts,
    )
    .await
    .unwrap_err();
    assert_eq!(err5, LocalBridgeError::Timeout);
    assert!(
        started.elapsed() < Duration::from_millis(800),
        "total stream timeout took too long: {:?}",
        started.elapsed()
    );
    assert!(rx5.recv().await.is_some());

    server.await.expect("server join");
}
