//! Outbound loopback HTTP/1.1 streaming bridge to local Ollama and OpenAI-compatible runtimes (`I-01`, `I-08`, `I-11`).

use std::fmt;
use std::future::Future;
use std::time::Duration;

use kairem_ir::Dialect;
use kairem_ir::tunnel::LocalBackendKind;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::mpsc;
use tokio::time::Instant;

use crate::config::{LocalBackendConfig, LocalBridgeTimeouts};

/// Maximum permitted HTTP response header size from a local inference engine (16 KiB).
pub const MAX_RESPONSE_HEADER_BYTES: usize = 16_384;

/// Maximum bytes emitted per forwarded chunk so tunnel frames stay well below `MAX_TUNNEL_FRAME_BYTES`.
pub const MAX_BRIDGE_CHUNK_BYTES: usize = 65_536;

const MAX_CHUNK_LINE_BYTES: usize = 1_024;
const MAX_TRAILER_BYTES: usize = 16_384;

/// Redacted errors produced by the local inference bridge (`I-01`, `I-02`).
///
/// Never echoes request prompts or local upstream error response bodies.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LocalBridgeError {
    DialectMismatch,
    ConnectFailed,
    WriteFailed,
    InvalidResponse,
    HeaderTooLarge,
    UpstreamStatus(u16),
    InvalidChunkedEncoding,
    Timeout,
    Io,
}

impl LocalBridgeError {
    /// Returns a tunnel-valid HTTP status code (`400..=599`) representing this failure.
    #[must_use]
    pub const fn http_status(&self) -> u16 {
        match self {
            Self::DialectMismatch => 400,
            Self::Timeout => 504,
            Self::UpstreamStatus(status) if *status >= 400 && *status <= 599 => *status,
            Self::ConnectFailed
            | Self::WriteFailed
            | Self::InvalidResponse
            | Self::HeaderTooLarge
            | Self::UpstreamStatus(_)
            | Self::InvalidChunkedEncoding
            | Self::Io => 502,
        }
    }

    /// Returns a static, redacted message safe to emit in `TunnelFrame::StreamError`.
    #[must_use]
    pub const fn redacted_message(&self) -> &'static str {
        match self {
            Self::DialectMismatch => "target dialect mismatch for local backend",
            Self::ConnectFailed => "local inference backend connection failed",
            Self::WriteFailed => "local inference request write failed",
            Self::InvalidResponse => "invalid HTTP response from local inference backend",
            Self::HeaderTooLarge => "local inference backend response headers exceeded limit",
            Self::UpstreamStatus(_) => "local inference backend returned non-success status",
            Self::InvalidChunkedEncoding => {
                "invalid chunked transfer encoding from local inference backend"
            }
            Self::Timeout => "local backend timed out",
            Self::Io => "local inference backend transport error",
        }
    }
}

impl fmt::Display for LocalBridgeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UpstreamStatus(status) => {
                write!(
                    f,
                    "local inference backend returned non-success HTTP status {status}"
                )
            }
            other => f.write_str(other.redacted_message()),
        }
    }
}

impl std::error::Error for LocalBridgeError {}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum BodyFraming {
    Chunked,
    ContentLength(u64),
    CloseDelimited,
}

/// Streams a single inference request strictly outbound to a loopback local backend (`I-11`)
/// using [`LocalBridgeTimeouts::default`].
///
/// Dropping this future immediately drops the underlying `TcpStream`, halting local generation
/// within milliseconds (`I-08`).
pub async fn stream_local_inference(
    backend: &LocalBackendConfig,
    target_dialect: Dialect,
    payload: &[u8],
    chunk_tx: mpsc::Sender<Vec<u8>>,
) -> Result<(), LocalBridgeError> {
    stream_local_inference_with_timeouts(
        backend,
        target_dialect,
        payload,
        chunk_tx,
        LocalBridgeTimeouts::default(),
    )
    .await
}

/// Streams a single inference request strictly outbound to a loopback local backend (`I-11`),
/// enforcing connect, response-header, per-chunk idle, and total-stream deadlines.
///
/// Dropping this future immediately drops the underlying `TcpStream`, halting local generation
/// within milliseconds (`I-08`).
pub async fn stream_local_inference_with_timeouts(
    backend: &LocalBackendConfig,
    target_dialect: Dialect,
    payload: &[u8],
    chunk_tx: mpsc::Sender<Vec<u8>>,
    timeouts: LocalBridgeTimeouts,
) -> Result<(), LocalBridgeError> {
    if backend.backend().dialect() != target_dialect {
        return Err(LocalBridgeError::DialectMismatch);
    }

    let now = Instant::now();
    let total_deadline = add_millis(now, timeouts.total_stream_ms);
    let connect_deadline = add_millis(now, timeouts.connect_ms).min(total_deadline);
    let stream = with_deadline(connect_deadline, async {
        TcpStream::connect(backend.socket_addr())
            .await
            .map_err(|_| LocalBridgeError::ConnectFailed)
    })
    .await?;
    let _ = stream.set_nodelay(true);

    let path = target_path(backend);
    let host_header = backend.host_header_value();
    stream_over_io_with_deadline(
        stream,
        &host_header,
        &path,
        payload,
        chunk_tx,
        timeouts,
        total_deadline,
    )
    .await
}

fn add_millis(base: Instant, ms: u64) -> Instant {
    base.checked_add(Duration::from_millis(ms))
        .unwrap_or_else(|| base + Duration::from_secs(365 * 24 * 3600))
}

async fn with_deadline<F, T>(deadline: Instant, fut: F) -> Result<T, LocalBridgeError>
where
    F: Future<Output = Result<T, LocalBridgeError>>,
{
    if Instant::now() >= deadline {
        return Err(LocalBridgeError::Timeout);
    }
    match tokio::time::timeout_at(deadline, fut).await {
        Ok(res) => res,
        Err(_) => Err(LocalBridgeError::Timeout),
    }
}

async fn read_with_timeout<S: AsyncRead + Unpin>(
    stream: &mut S,
    buf: &mut [u8],
    chunk_idle_ms: u64,
    total_deadline: Instant,
) -> Result<usize, LocalBridgeError> {
    let deadline = add_millis(Instant::now(), chunk_idle_ms).min(total_deadline);
    with_deadline(deadline, async {
        stream.read(buf).await.map_err(|_| LocalBridgeError::Io)
    })
    .await
}

fn target_path(backend: &LocalBackendConfig) -> String {
    match backend.backend() {
        LocalBackendKind::Ollama => format!("{}/api/chat", backend.base_path()),
        LocalBackendKind::OpenAiCompatible => {
            format!("{}/v1/chat/completions", backend.base_path())
        }
    }
}

async fn stream_over_io_with_deadline<S>(
    mut stream: S,
    host_header: &str,
    path: &str,
    payload: &[u8],
    chunk_tx: mpsc::Sender<Vec<u8>>,
    timeouts: LocalBridgeTimeouts,
    total_deadline: Instant,
) -> Result<(), LocalBridgeError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let request_head = format!(
        "POST {path} HTTP/1.1\r\nHost: {host_header}\r\nContent-Type: application/json\r\nContent-Length: {len}\r\nConnection: close\r\n\r\n",
        len = payload.len()
    );

    let headers_deadline =
        add_millis(Instant::now(), timeouts.response_headers_ms).min(total_deadline);
    let (framing, remainder) = with_deadline(headers_deadline, async {
        stream
            .write_all(request_head.as_bytes())
            .await
            .map_err(|_| LocalBridgeError::WriteFailed)?;
        if !payload.is_empty() {
            stream
                .write_all(payload)
                .await
                .map_err(|_| LocalBridgeError::WriteFailed)?;
        }
        stream
            .flush()
            .await
            .map_err(|_| LocalBridgeError::WriteFailed)?;

        read_response_headers(&mut stream).await
    })
    .await?;

    match framing {
        BodyFraming::Chunked => {
            stream_chunked_body(
                &mut stream,
                remainder,
                &chunk_tx,
                timeouts.chunk_idle_ms,
                total_deadline,
            )
            .await
        }
        BodyFraming::ContentLength(total) => {
            stream_fixed_body(
                &mut stream,
                remainder,
                total,
                &chunk_tx,
                timeouts.chunk_idle_ms,
                total_deadline,
            )
            .await
        }
        BodyFraming::CloseDelimited => {
            stream_eof_body(
                &mut stream,
                remainder,
                &chunk_tx,
                timeouts.chunk_idle_ms,
                total_deadline,
            )
            .await
        }
    }
}

async fn read_response_headers<S: AsyncRead + Unpin>(
    stream: &mut S,
) -> Result<(BodyFraming, Vec<u8>), LocalBridgeError> {
    let mut buf = Vec::with_capacity(1024);
    let mut tmp = [0u8; 4096];

    let header_end = loop {
        if let Some(pos) = find_crlf_crlf(&buf) {
            let end = pos + 4;
            if end > MAX_RESPONSE_HEADER_BYTES {
                return Err(LocalBridgeError::HeaderTooLarge);
            }
            break end;
        }
        if buf.len() >= MAX_RESPONSE_HEADER_BYTES {
            return Err(LocalBridgeError::HeaderTooLarge);
        }

        let n = stream
            .read(&mut tmp)
            .await
            .map_err(|_| LocalBridgeError::Io)?;
        if n == 0 {
            return Err(LocalBridgeError::InvalidResponse);
        }
        buf.extend_from_slice(&tmp[..n]);
    };

    let header_bytes = &buf[..header_end - 4];
    let framing = parse_response_head(header_bytes)?;
    let remainder = buf.split_off(header_end);
    Ok((framing, remainder))
}

fn parse_response_head(header_bytes: &[u8]) -> Result<BodyFraming, LocalBridgeError> {
    let header_str =
        std::str::from_utf8(header_bytes).map_err(|_| LocalBridgeError::InvalidResponse)?;
    let mut lines = header_str.split("\r\n");
    let status_line = lines.next().ok_or(LocalBridgeError::InvalidResponse)?;

    let status = parse_status_line(status_line)?;
    if !(200..=299).contains(&status) {
        return Err(LocalBridgeError::UpstreamStatus(status));
    }

    let mut has_transfer_encoding = false;
    let mut content_length: Option<u64> = None;

    for line in lines {
        if line.is_empty() {
            continue;
        }
        let (name, value) = line
            .split_once(':')
            .ok_or(LocalBridgeError::InvalidResponse)?;
        let name = name.trim();
        let value = value.trim();
        if name.eq_ignore_ascii_case("transfer-encoding") {
            if has_transfer_encoding || !value.eq_ignore_ascii_case("chunked") {
                return Err(LocalBridgeError::InvalidResponse);
            }
            has_transfer_encoding = true;
        } else if name.eq_ignore_ascii_case("content-length") {
            let parsed = value
                .parse::<u64>()
                .map_err(|_| LocalBridgeError::InvalidResponse)?;
            if let Some(prev) = content_length
                && prev != parsed
            {
                return Err(LocalBridgeError::InvalidResponse);
            }
            content_length = Some(parsed);
        }
    }

    if has_transfer_encoding && content_length.is_some() {
        return Err(LocalBridgeError::InvalidResponse);
    }

    if has_transfer_encoding {
        Ok(BodyFraming::Chunked)
    } else if let Some(len) = content_length {
        Ok(BodyFraming::ContentLength(len))
    } else {
        Ok(BodyFraming::CloseDelimited)
    }
}

fn parse_status_line(line: &str) -> Result<u16, LocalBridgeError> {
    let mut parts = line.splitn(3, ' ');
    let version = parts.next().ok_or(LocalBridgeError::InvalidResponse)?;
    if !matches!(version, "HTTP/1.1" | "HTTP/1.0") {
        return Err(LocalBridgeError::InvalidResponse);
    }
    let code_str = parts.next().ok_or(LocalBridgeError::InvalidResponse)?;
    if code_str.len() != 3 || !code_str.bytes().all(|b| b.is_ascii_digit()) {
        return Err(LocalBridgeError::InvalidResponse);
    }
    code_str
        .parse::<u16>()
        .map_err(|_| LocalBridgeError::InvalidResponse)
}

async fn send_slices(
    chunk_tx: &mpsc::Sender<Vec<u8>>,
    data: &[u8],
    total_deadline: Instant,
) -> Result<bool, LocalBridgeError> {
    for piece in data.chunks(MAX_BRIDGE_CHUNK_BYTES) {
        if piece.is_empty() {
            continue;
        }
        if Instant::now() >= total_deadline {
            return Err(LocalBridgeError::Timeout);
        }
        match tokio::time::timeout_at(total_deadline, chunk_tx.send(piece.to_vec())).await {
            Ok(Ok(())) => {}
            Ok(Err(_)) => return Ok(false),
            Err(_) => return Err(LocalBridgeError::Timeout),
        }
    }
    Ok(true)
}

async fn stream_eof_body<S: AsyncRead + Unpin>(
    stream: &mut S,
    initial: Vec<u8>,
    chunk_tx: &mpsc::Sender<Vec<u8>>,
    chunk_idle_ms: u64,
    total_deadline: Instant,
) -> Result<(), LocalBridgeError> {
    if !initial.is_empty() && !send_slices(chunk_tx, &initial, total_deadline).await? {
        return Ok(());
    }
    let mut buf = vec![0u8; MAX_BRIDGE_CHUNK_BYTES];
    loop {
        let n = read_with_timeout(stream, &mut buf, chunk_idle_ms, total_deadline).await?;
        if n == 0 {
            return Ok(());
        }
        if !send_slices(chunk_tx, &buf[..n], total_deadline).await? {
            return Ok(());
        }
    }
}

async fn stream_fixed_body<S: AsyncRead + Unpin>(
    stream: &mut S,
    initial: Vec<u8>,
    mut remaining: u64,
    chunk_tx: &mpsc::Sender<Vec<u8>>,
    chunk_idle_ms: u64,
    total_deadline: Instant,
) -> Result<(), LocalBridgeError> {
    if !initial.is_empty() && remaining > 0 {
        let take = usize::try_from(remaining)
            .unwrap_or(usize::MAX)
            .min(initial.len());
        if !send_slices(chunk_tx, &initial[..take], total_deadline).await? {
            return Ok(());
        }
        remaining -= take as u64;
    }

    let mut buf = vec![0u8; MAX_BRIDGE_CHUNK_BYTES];
    while remaining > 0 {
        let max_read = usize::try_from(remaining)
            .unwrap_or(MAX_BRIDGE_CHUNK_BYTES)
            .min(buf.len());
        let n =
            read_with_timeout(stream, &mut buf[..max_read], chunk_idle_ms, total_deadline).await?;
        if n == 0 {
            return Err(LocalBridgeError::InvalidResponse);
        }
        if !send_slices(chunk_tx, &buf[..n], total_deadline).await? {
            return Ok(());
        }
        remaining -= n as u64;
    }
    Ok(())
}

async fn stream_chunked_body<S: AsyncRead + Unpin>(
    stream: &mut S,
    mut buf: Vec<u8>,
    chunk_tx: &mpsc::Sender<Vec<u8>>,
    chunk_idle_ms: u64,
    total_deadline: Instant,
) -> Result<(), LocalBridgeError> {
    let mut tmp = vec![0u8; 16_384];

    loop {
        // 1. Read chunk size line terminated by CRLF.
        let line_end = loop {
            if let Some(pos) = find_crlf(&buf) {
                if pos > MAX_CHUNK_LINE_BYTES {
                    return Err(LocalBridgeError::InvalidChunkedEncoding);
                }
                break pos;
            }
            if buf.len() > MAX_CHUNK_LINE_BYTES {
                return Err(LocalBridgeError::InvalidChunkedEncoding);
            }
            let n = read_with_timeout(stream, &mut tmp, chunk_idle_ms, total_deadline).await?;
            if n == 0 {
                return Err(LocalBridgeError::InvalidChunkedEncoding);
            }
            buf.extend_from_slice(&tmp[..n]);
        };

        let chunk_size = parse_chunk_size_line(&buf[..line_end])?;
        buf.drain(..line_end + 2);

        if chunk_size == 0 {
            // Consume optional trailer section terminated by an empty CRLF line.
            return consume_chunked_trailers(stream, &mut buf, chunk_idle_ms, total_deadline).await;
        }

        // 2. Stream `chunk_size` payload bytes immediately as they arrive.
        let mut remaining = chunk_size;
        while remaining > 0 {
            if buf.is_empty() {
                let n = read_with_timeout(stream, &mut tmp, chunk_idle_ms, total_deadline).await?;
                if n == 0 {
                    return Err(LocalBridgeError::InvalidChunkedEncoding);
                }
                buf.extend_from_slice(&tmp[..n]);
            }

            let take = usize::try_from(remaining)
                .unwrap_or(usize::MAX)
                .min(buf.len());
            if !send_slices(chunk_tx, &buf[..take], total_deadline).await? {
                return Ok(());
            }
            buf.drain(..take);
            remaining -= take as u64;
        }

        // 3. Require exact CRLF terminator after chunk payload.
        while buf.len() < 2 {
            let n = read_with_timeout(stream, &mut tmp, chunk_idle_ms, total_deadline).await?;
            if n == 0 {
                return Err(LocalBridgeError::InvalidChunkedEncoding);
            }
            buf.extend_from_slice(&tmp[..n]);
        }
        if &buf[..2] != b"\r\n" {
            return Err(LocalBridgeError::InvalidChunkedEncoding);
        }
        buf.drain(..2);
    }
}

async fn consume_chunked_trailers<S: AsyncRead + Unpin>(
    stream: &mut S,
    buf: &mut Vec<u8>,
    chunk_idle_ms: u64,
    total_deadline: Instant,
) -> Result<(), LocalBridgeError> {
    let mut consumed = 0usize;
    let mut tmp = [0u8; 1024];

    loop {
        if let Some(pos) = find_crlf(buf) {
            consumed = consumed.saturating_add(pos + 2);
            if consumed > MAX_TRAILER_BYTES {
                return Err(LocalBridgeError::InvalidChunkedEncoding);
            }
            buf.drain(..pos + 2);
            if pos == 0 {
                return Ok(());
            }
            continue;
        }
        if consumed.saturating_add(buf.len()) > MAX_TRAILER_BYTES {
            return Err(LocalBridgeError::InvalidChunkedEncoding);
        }
        let n = read_with_timeout(stream, &mut tmp, chunk_idle_ms, total_deadline).await?;
        if n == 0 {
            return Err(LocalBridgeError::InvalidChunkedEncoding);
        }
        buf.extend_from_slice(&tmp[..n]);
    }
}

fn parse_chunk_size_line(line: &[u8]) -> Result<u64, LocalBridgeError> {
    let line_str =
        std::str::from_utf8(line).map_err(|_| LocalBridgeError::InvalidChunkedEncoding)?;
    let size_part = line_str
        .split(';')
        .next()
        .unwrap_or("")
        .trim_end_matches([' ', '\t']);
    if size_part.is_empty() || !size_part.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(LocalBridgeError::InvalidChunkedEncoding);
    }
    u64::from_str_radix(size_part, 16).map_err(|_| LocalBridgeError::InvalidChunkedEncoding)
}

fn find_crlf(haystack: &[u8]) -> Option<usize> {
    haystack.windows(2).position(|w| w == b"\r\n")
}

fn find_crlf_crlf(haystack: &[u8]) -> Option<usize> {
    haystack.windows(4).position(|w| w == b"\r\n\r\n")
}

#[cfg(test)]
mod tests {
    use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
    use tokio::sync::mpsc;
    use tokio::time::Instant;

    use crate::config::LocalBridgeTimeouts;

    use super::{
        LocalBridgeError, MAX_BRIDGE_CHUNK_BYTES, MAX_RESPONSE_HEADER_BYTES, add_millis,
        stream_over_io_with_deadline,
    };

    async fn stream_over_io<S>(
        stream: S,
        host_header: &str,
        path: &str,
        payload: &[u8],
        chunk_tx: mpsc::Sender<Vec<u8>>,
    ) -> Result<(), LocalBridgeError>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        let timeouts = LocalBridgeTimeouts::default();
        let total_deadline = add_millis(Instant::now(), timeouts.total_stream_ms);
        stream_over_io_with_deadline(
            stream,
            host_header,
            path,
            payload,
            chunk_tx,
            timeouts,
            total_deadline,
        )
        .await
    }

    #[tokio::test]
    async fn streams_chunked_ollama_ndjson_over_duplex() {
        let (client_io, mut server_io) = tokio::io::duplex(4096);
        let payload = br#"{"model":"llama3.1:8b","messages":[{"role":"user","content":"hi"}]}"#;
        let expected_payload = payload.to_vec();

        let server = tokio::spawn(async move {
            let mut req = vec![0u8; 512];
            let n = server_io.read(&mut req).await.expect("read req");
            let req_text = std::str::from_utf8(&req[..n]).expect("utf8 req");
            assert!(req_text.starts_with("POST /api/chat HTTP/1.1\r\n"));
            assert!(req_text.contains("Host: 127.0.0.1:11434\r\n"));
            assert!(req_text.ends_with(std::str::from_utf8(&expected_payload).expect("utf8")));

            let c1 = b"{\"message\":{\"content\":\"Hel\"}}\n";
            let c2 = b"{\"message\":{\"content\":\"lo\"},\"done\":true}\n";
            let resp = format!(
                "HTTP/1.1 200 OK\r\nTransfer-Encoding: Chunked\r\nContent-Type: application/x-ndjson\r\n\r\n{:x};ext=1\r\n{}\r\n{:x}\r\n{}\r\n0\r\nX-Trailer: ok\r\n\r\n",
                c1.len(),
                std::str::from_utf8(c1).expect("c1"),
                c2.len(),
                std::str::from_utf8(c2).expect("c2"),
            );
            server_io
                .write_all(resp.as_bytes())
                .await
                .expect("write resp");
        });

        let (tx, mut rx) = mpsc::channel(8);
        let res = stream_over_io(client_io, "127.0.0.1:11434", "/api/chat", payload, tx).await;
        assert_eq!(res, Ok(()));
        server.await.expect("server join");

        let mut collected = Vec::new();
        while let Some(chunk) = rx.recv().await {
            assert!(chunk.len() <= MAX_BRIDGE_CHUNK_BYTES);
            collected.extend_from_slice(&chunk);
        }
        assert_eq!(
            collected,
            b"{\"message\":{\"content\":\"Hel\"}}\n{\"message\":{\"content\":\"lo\"},\"done\":true}\n"
        );
    }

    #[tokio::test]
    async fn streams_content_length_and_splits_oversized_body() {
        let (client_io, mut server_io) = tokio::io::duplex(200_000);
        let body = vec![b'x'; MAX_BRIDGE_CHUNK_BYTES + 123];
        let body_clone = body.clone();

        let server = tokio::spawn(async move {
            let mut drain = [0u8; 256];
            let _ = server_io.read(&mut drain).await;
            let head = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n",
                body_clone.len()
            );
            server_io.write_all(head.as_bytes()).await.expect("head");
            server_io.write_all(&body_clone).await.expect("body");
        });

        let (tx, mut rx) = mpsc::channel(16);
        let (bridge_res, received) = tokio::join!(
            stream_over_io(
                client_io,
                "127.0.0.1:8000",
                "/v1/chat/completions",
                b"{}",
                tx
            ),
            async {
                let mut chunks = Vec::new();
                while let Some(c) = rx.recv().await {
                    assert!(c.len() <= MAX_BRIDGE_CHUNK_BYTES);
                    chunks.push(c);
                }
                chunks
            }
        );
        assert_eq!(bridge_res, Ok(()));
        server.await.expect("server");
        assert!(received.len() >= 2);
        let joined: Vec<u8> = received.into_iter().flatten().collect();
        assert_eq!(joined, body);
    }

    #[tokio::test]
    async fn non_2xx_returns_redacted_status_without_body_leak() {
        let (client_io, mut server_io) = tokio::io::duplex(4096);
        let server = tokio::spawn(async move {
            let mut drain = [0u8; 256];
            let _ = server_io.read(&mut drain).await;
            let resp = b"HTTP/1.1 500 Internal Server Error\r\nContent-Length: 29\r\n\r\nSECRET_PROMPT_ECHO_NEVER_LEAK";
            server_io.write_all(resp).await.expect("resp");
        });

        let (tx, _rx) = mpsc::channel(4);
        let err = stream_over_io(client_io, "127.0.0.1:11434", "/api/chat", b"{}", tx)
            .await
            .unwrap_err();
        server.await.expect("server");
        assert_eq!(err, LocalBridgeError::UpstreamStatus(500));
        assert_eq!(err.http_status(), 500);
        let display = err.to_string();
        let debug = format!("{err:?}");
        assert!(!display.contains("SECRET_PROMPT_ECHO"));
        assert!(!debug.contains("SECRET_PROMPT_ECHO"));
    }

    #[tokio::test]
    async fn rejects_oversized_headers_and_malformed_chunked_encoding() {
        let (client_io, mut server_io) = tokio::io::duplex(32_768);
        let server = tokio::spawn(async move {
            let mut drain = [0u8; 256];
            let _ = server_io.read(&mut drain).await;
            let oversized = format!(
                "HTTP/1.1 200 OK\r\nX-Pad: {}\r\n\r\n",
                "a".repeat(MAX_RESPONSE_HEADER_BYTES)
            );
            let _ = server_io.write_all(oversized.as_bytes()).await;
        });

        let (tx, _rx) = mpsc::channel(4);
        let err = stream_over_io(client_io, "127.0.0.1:11434", "/api/chat", b"{}", tx)
            .await
            .unwrap_err();
        let _ = server.await;
        assert_eq!(err, LocalBridgeError::HeaderTooLarge);

        let (client_io2, mut server_io2) = tokio::io::duplex(4096);
        let server2 = tokio::spawn(async move {
            let mut drain = [0u8; 256];
            let _ = server_io2.read(&mut drain).await;
            let bad = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nZZZ\r\nhello\r\n";
            let _ = server_io2.write_all(bad).await;
        });
        let (tx2, _rx2) = mpsc::channel(4);
        let err2 = stream_over_io(client_io2, "127.0.0.1:11434", "/api/chat", b"{}", tx2)
            .await
            .unwrap_err();
        let _ = server2.await;
        assert_eq!(err2, LocalBridgeError::InvalidChunkedEncoding);
    }

    #[tokio::test]
    async fn rejects_ambiguous_te_cl_and_unsupported_transfer_encodings() {
        let cases: &[&[u8]] = &[
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Length: 5\r\n\r\n5\r\nhello\r\n0\r\n\r\n",
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip\r\n\r\nhello",
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip, chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n",
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: identity\r\n\r\nhello",
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
        ];

        for raw_resp in cases {
            let (client_io, mut server_io) = tokio::io::duplex(4096);
            let resp_bytes = (*raw_resp).to_vec();
            let server = tokio::spawn(async move {
                let mut drain = [0u8; 256];
                let _ = server_io.read(&mut drain).await;
                let _ = server_io.write_all(&resp_bytes).await;
            });

            let (tx, _rx) = mpsc::channel(4);
            let err = stream_over_io(client_io, "127.0.0.1:11434", "/api/chat", b"{}", tx)
                .await
                .unwrap_err();
            let _ = server.await;
            assert_eq!(
                err,
                LocalBridgeError::InvalidResponse,
                "expected InvalidResponse for {:?}",
                std::str::from_utf8(raw_resp)
            );
        }
    }
}
