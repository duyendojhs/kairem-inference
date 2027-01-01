//! I-08: measure disconnect to upstream socket release using local HTTP peers.
use std::time::{Duration, Instant};

use kairem_gateway::{abort::bridge_stream, pipeline::GatewayRoute};
use kairem_ir::Dialect;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::time::timeout;

const REQUEST: &[u8] = b"GET /stream HTTP/1.1\r\nHost: localhost\r\n\r\n";
const RESPONSE: &[u8] =
    b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nConnection: close\r\n\r\ndata: ok\n\n";

async fn connected_pair() -> (TcpStream, TcpStream) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let client = TcpStream::connect(listener.local_addr().unwrap())
        .await
        .unwrap();
    let (server, _) = listener.accept().await.unwrap();
    (client, server)
}

async fn expect_bytes(socket: &mut TcpStream, expected: &[u8]) {
    let mut bytes = vec![0; expected.len()];
    socket.read_exact(&mut bytes).await.unwrap();
    assert_eq!(bytes, expected);
}

async fn disconnect(close_sender: bool) {
    let (mut client, mut downstream) = connected_pair().await;
    let (mut upstream, mut provider) = connected_pair().await;
    client.write_all(REQUEST).await.unwrap();
    expect_bytes(&mut downstream, REQUEST).await;

    let mut stream = bridge_stream(
        GatewayRoute::direct(Dialect::OpenAi, Dialect::OpenAi),
        1,
        move |_, tx| async move {
            upstream.write_all(REQUEST).await.unwrap();
            let mut bytes = vec![0; RESPONSE.len()];
            upstream.read_exact(&mut bytes).await.unwrap();
            tx.send(bytes).await.unwrap();
            if close_sender {
                drop(tx);
            }
            // The producer still owns the socket, even if it has finished sending.
            let _ = upstream.read_u8().await;
        },
    );
    expect_bytes(&mut provider, REQUEST).await;
    provider.write_all(RESPONSE).await.unwrap();
    let first = stream.next_chunk().await.unwrap().unwrap();
    downstream.write_all(&first).await.unwrap();
    expect_bytes(&mut client, RESPONSE).await;
    if close_sender {
        assert!(stream.next_chunk().await.is_none());
    }

    let started = Instant::now();
    drop(client);
    timeout(Duration::from_millis(50), async {
        assert_eq!(downstream.read(&mut [0]).await.unwrap(), 0);
        drop(stream);
        assert_eq!(provider.read(&mut [0]).await.unwrap(), 0);
    })
    .await
    .expect("client disconnect must close the upstream socket within 50 ms");
    assert!(started.elapsed() < Duration::from_millis(50));
}

#[tokio::test]
async fn http_disconnect_releases_streaming_upstream() {
    timeout(Duration::from_secs(5), disconnect(false))
        .await
        .unwrap();
}

#[tokio::test]
async fn http_disconnect_after_sender_eof_releases_upstream() {
    timeout(Duration::from_secs(5), disconnect(true))
        .await
        .unwrap();
}
