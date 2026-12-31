//! Invariant I-08: Client disconnect or explicit abort propagates to upstream
//! streams in `< 50ms`, freezing token generation even under backpressure stalls
//! or uncooperative upstreams (100% offline deterministic mock upstreams).

#![forbid(unsafe_code)]

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use kairem_gateway::abort::bridge_stream;
use kairem_gateway::pipeline::GatewayRoute;
use kairem_ir::Dialect;
use tokio::sync::Notify;

const ABORT_BUDGET: Duration = Duration::from_millis(50);

#[tokio::test]
async fn bridge_queue_cap_is_bounded_for_untrusted_buffer_sizes() {
    for (requested, expected) in [(0, 1), (4, 4), (usize::MAX, 64)] {
        let (report, capacity) = tokio::sync::oneshot::channel();
        let mut stream = bridge_stream(
            GatewayRoute::direct(Dialect::OpenAi, Dialect::OpenAi),
            requested,
            move |_, tx| async move {
                report.send(tx.max_capacity()).unwrap();
                for _ in 0..expected {
                    tx.send(vec![1]).await.unwrap();
                }
            },
        );
        assert_eq!(capacity.await.unwrap(), expected);
        for _ in 0..expected {
            assert_eq!(stream.next_chunk().await.unwrap().unwrap(), [1]);
        }
        assert!(stream.next_chunk().await.is_none());
    }
}

#[tokio::test]
async fn fragmented_oversize_frame_fails_before_slow_sender_finishes() {
    use kairem_gateway::pipeline::ProtocolError;
    use kairem_sse::{SseDecoder, SseError};

    let limit = SseDecoder::DEFAULT_MAX_FRAME_BYTES;
    let mut stream = bridge_stream(
        GatewayRoute::direct(Dialect::OpenAi, Dialect::Anthropic),
        1,
        move |_, tx| async move {
            for chunk in vec![b'x'; limit].chunks(4096) {
                tx.send(chunk.to_vec()).await.unwrap();
                tokio::task::yield_now().await;
            }
            tx.send(vec![b'x']).await.unwrap();
            std::future::pending::<()>().await;
        },
    );
    let result = tokio::time::timeout(Duration::from_secs(5), stream.next_chunk())
        .await
        .expect("limit must apply without a newline or EOF");
    assert_eq!(
        result,
        Some(Err(ProtocolError::Sse(SseError::FrameTooLarge { limit })))
    );
    assert!(stream.next_chunk().await.is_none());
}

struct UpstreamDropGuard {
    dropped: Arc<AtomicBool>,
    notify: Arc<Notify>,
}

impl Drop for UpstreamDropGuard {
    fn drop(&mut self) {
        self.dropped.store(true, Ordering::SeqCst);
        self.notify.notify_one();
    }
}

async fn await_drop_within_budget(
    dropped: &AtomicBool,
    notify: &Notify,
    started: Instant,
    label: &str,
) {
    if !dropped.load(Ordering::SeqCst) {
        tokio::time::timeout(ABORT_BUDGET, notify.notified())
            .await
            .unwrap_or_else(|_| {
                panic!("I-08 violated ({label}): upstream did not drop within 50ms")
            });
    }
    let elapsed = started.elapsed();
    assert!(
        elapsed < ABORT_BUDGET,
        "I-08 violated ({label}): abort propagation took {elapsed:?} (>= 50ms)"
    );
    assert!(dropped.load(Ordering::SeqCst));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn client_drop_during_active_streaming_cancels_upstream_under_50ms_and_freezes_tokens() {
    let dropped = Arc::new(AtomicBool::new(false));
    let notify = Arc::new(Notify::new());
    let emitted_tokens = Arc::new(AtomicUsize::new(0));

    let d_flag = Arc::clone(&dropped);
    let d_notify = Arc::clone(&notify);
    let tokens = Arc::clone(&emitted_tokens);

    let mut stream = bridge_stream(
        GatewayRoute::direct(Dialect::OpenAi, Dialect::OpenAi),
        4,
        move |mut signal, tx| async move {
            let _guard = UpstreamDropGuard {
                dropped: d_flag,
                notify: d_notify,
            };
            loop {
                tokio::select! {
                    biased;
                    () = signal.cancelled() => break,
                    () = tokio::time::sleep(Duration::from_millis(2)) => {
                        let seq = tokens.fetch_add(1, Ordering::SeqCst) + 1;
                        let chunk = format!("data: {{\"tok\":{seq}}}\n\n").into_bytes();
                        if tx.send(chunk).await.is_err() {
                            break;
                        }
                    }
                }
            }
        },
    );

    let first = stream
        .next_chunk()
        .await
        .expect("first chunk")
        .expect("valid chunk");
    assert!(first.starts_with(b"data: "));

    let started = Instant::now();
    drop(stream);

    await_drop_within_budget(&dropped, &notify, started, "client_drop_active").await;

    let frozen_tokens = emitted_tokens.load(Ordering::SeqCst);
    assert!(frozen_tokens >= 1);
    tokio::time::sleep(Duration::from_millis(25)).await;
    assert_eq!(
        emitted_tokens.load(Ordering::SeqCst),
        frozen_tokens,
        "upstream continued generating tokens after client drop"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn explicit_client_abort_cancels_and_drops_upstream_under_50ms() {
    let dropped = Arc::new(AtomicBool::new(false));
    let notify = Arc::new(Notify::new());
    let emitted_tokens = Arc::new(AtomicUsize::new(0));

    let d_flag = Arc::clone(&dropped);
    let d_notify = Arc::clone(&notify);
    let tokens = Arc::clone(&emitted_tokens);

    let mut stream = bridge_stream(
        GatewayRoute::direct(Dialect::OpenAi, Dialect::Anthropic),
        4,
        move |mut signal, tx| async move {
            let _guard = UpstreamDropGuard {
                dropped: d_flag,
                notify: d_notify,
            };
            loop {
                tokio::select! {
                    biased;
                    () = signal.cancelled() => break,
                    () = tokio::time::sleep(Duration::from_millis(2)) => {
                        let seq = tokens.fetch_add(1, Ordering::SeqCst) + 1;
                        let chunk = format!(
                            "data: {{\"id\":\"m1\",\"model\":\"gpt-5\",\"choices\":[{{\"delta\":{{\"content\":\"t{seq}\"}}}}]}}\n\n"
                        )
                        .into_bytes();
                        if tx.send(chunk).await.is_err() {
                            break;
                        }
                    }
                }
            }
        },
    );

    let first = stream
        .next_chunk()
        .await
        .expect("first translated chunk")
        .expect("valid translation");
    assert!(
        std::str::from_utf8(&first)
            .expect("utf8")
            .contains("event: content_block_delta")
    );

    let started = Instant::now();
    stream.abort();

    await_drop_within_budget(&dropped, &notify, started, "explicit_abort").await;
    assert!(stream.next_chunk().await.is_none());

    let frozen_tokens = emitted_tokens.load(Ordering::SeqCst);
    tokio::time::sleep(Duration::from_millis(25)).await;
    assert_eq!(
        emitted_tokens.load(Ordering::SeqCst),
        frozen_tokens,
        "upstream continued generating tokens after explicit abort"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn backpressure_full_channel_stall_still_aborts_upstream_under_50ms() {
    let dropped = Arc::new(AtomicBool::new(false));
    let notify = Arc::new(Notify::new());
    let stalled_ready = Arc::new(Notify::new());
    let sent_count = Arc::new(AtomicUsize::new(0));

    let d_flag = Arc::clone(&dropped);
    let d_notify = Arc::clone(&notify);
    let s_ready = Arc::clone(&stalled_ready);
    let s_count = Arc::clone(&sent_count);

    // buffer = 1: chunk 1 fills client_rx, chunk 2 blocks bridge inside client_tx.send(),
    // chunk 3 fills upstream_rx, chunk 4 blocks upstream on upstream_tx.send().
    let stream = bridge_stream(
        GatewayRoute::direct(Dialect::OpenAi, Dialect::OpenAi),
        1,
        move |mut signal, tx| async move {
            let _guard = UpstreamDropGuard {
                dropped: d_flag,
                notify: d_notify,
            };
            for seq in 1usize..=100 {
                let chunk = format!("data: {{\"tok\":{seq}}}\n\n").into_bytes();
                let sent = tokio::select! {
                    biased;
                    () = signal.cancelled() => break,
                    res = tx.send(chunk) => res,
                };
                if sent.is_err() {
                    break;
                }
                let n = s_count.fetch_add(1, Ordering::SeqCst) + 1;
                if n == 3 {
                    s_ready.notify_one();
                }
            }
        },
    );

    tokio::time::timeout(Duration::from_millis(200), stalled_ready.notified())
        .await
        .expect("producer must reach backpressure stall");
    // Give the bridge task a brief moment to settle inside client_tx.send() while client never reads.
    tokio::time::sleep(Duration::from_millis(10)).await;
    assert_eq!(
        sent_count.load(Ordering::SeqCst),
        3,
        "bridge and upstream must be stalled under backpressure"
    );

    let started = Instant::now();
    drop(stream);

    await_drop_within_budget(&dropped, &notify, started, "backpressure_stall").await;
    assert_eq!(sent_count.load(Ordering::SeqCst), 3);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn uncooperative_upstream_ignoring_abort_signal_is_forcibly_dropped_under_50ms() {
    let dropped = Arc::new(AtomicBool::new(false));
    let notify = Arc::new(Notify::new());
    let post_sleep_emitted = Arc::new(AtomicUsize::new(0));

    let d_flag = Arc::clone(&dropped);
    let d_notify = Arc::clone(&notify);
    let emitted = Arc::clone(&post_sleep_emitted);

    let mut stream = bridge_stream(
        GatewayRoute::direct(Dialect::OpenAi, Dialect::Gemini),
        1,
        move |_ignored_signal, tx| async move {
            let _guard = UpstreamDropGuard {
                dropped: d_flag,
                notify: d_notify,
            };
            let chunk = b"data: {\"id\":\"u1\",\"model\":\"gpt-5\",\"choices\":[{\"delta\":{\"content\":\"first\"}}]}\n\n".to_vec();
            let _ = tx.send(chunk).await;

            // Deliberately ignore AbortSignal and loop sleeping to verify upstream_task.abort().
            loop {
                tokio::time::sleep(Duration::from_secs(60)).await;
                emitted.fetch_add(1, Ordering::SeqCst);
            }
        },
    );

    let first = stream
        .next_chunk()
        .await
        .expect("first translated chunk")
        .expect("ok");
    assert!(std::str::from_utf8(&first).expect("utf8").contains("first"));

    let started = Instant::now();
    drop(stream);

    await_drop_within_budget(&dropped, &notify, started, "uncooperative_upstream").await;
    assert_eq!(
        post_sleep_emitted.load(Ordering::SeqCst),
        0,
        "uncooperative upstream must be forcibly aborted before completing sleep"
    );
}
