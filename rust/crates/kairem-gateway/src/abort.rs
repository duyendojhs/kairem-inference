//! Immediate `< 50ms` client-disconnect and abort propagation to upstream streams (`I-08`).

use std::borrow::Cow;
use std::fmt;
use std::future::Future;

use tokio::sync::{mpsc, watch};

use crate::pipeline::{GatewayRoute, ProtocolError, StreamTranslator};

/// Cloneable cancellation observer woken immediately when the client aborts or disconnects (`I-08`).
#[derive(Clone, Debug)]
pub struct AbortSignal {
    rx: watch::Receiver<bool>,
}

impl AbortSignal {
    /// Returns `true` if cancellation has been signaled.
    #[must_use]
    pub fn is_aborted(&self) -> bool {
        *self.rx.borrow()
    }

    /// Resolves immediately if already aborted, otherwise awaits cancellation without polling.
    pub async fn cancelled(&mut self) {
        if *self.rx.borrow_and_update() {
            return;
        }
        while self.rx.changed().await.is_ok() {
            if *self.rx.borrow_and_update() {
                return;
            }
        }
    }
}

/// Client-owned cancellation handle whose explicit [`Self::abort`] or `Drop` immediately fires [`AbortSignal`].
#[derive(Debug)]
pub struct AbortHandle {
    tx: watch::Sender<bool>,
}

impl AbortHandle {
    /// Idempotently signals cancellation and wakes all linked [`AbortSignal`] observers immediately.
    pub fn abort(&self) {
        let _ = self.tx.send_if_modified(|aborted| {
            if *aborted {
                false
            } else {
                *aborted = true;
                true
            }
        });
    }

    /// Returns `true` if cancellation has been signaled.
    #[must_use]
    pub fn is_aborted(&self) -> bool {
        *self.tx.borrow()
    }
}

impl Drop for AbortHandle {
    fn drop(&mut self) {
        self.abort();
    }
}

/// Creates a linked `(AbortHandle, AbortSignal)` pair backed by `tokio::sync::watch`.
#[must_use]
pub fn abort_channel() -> (AbortHandle, AbortSignal) {
    let (tx, rx) = watch::channel(false);
    (AbortHandle { tx }, AbortSignal { rx })
}

/// Client-facing stream of translated wire chunks that propagates abort/drop immediately to upstream (`I-08`).
pub struct ClientStream {
    rx: mpsc::Receiver<Result<Vec<u8>, ProtocolError>>,
    _abort: AbortHandle,
}

impl fmt::Debug for ClientStream {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ClientStream")
            .field("aborted", &self._abort.is_aborted())
            .finish()
    }
}

impl ClientStream {
    /// Receives the next translated chunk, or `None` once aborted or cleanly finished.
    pub async fn next_chunk(&mut self) -> Option<Result<Vec<u8>, ProtocolError>> {
        if self._abort.is_aborted() {
            return None;
        }
        self.rx.recv().await
    }

    /// Explicitly cancels the stream and propagates abort to the upstream producer immediately.
    pub fn abort(&self) {
        self._abort.abort();
    }
}

/// Bridges an upstream byte producer through [`StreamTranslator`] into a [`ClientStream`] with immediate abort propagation (`I-08`).
///
/// Each channel buffers between 1 and 64 chunks. This bounds read-ahead even
/// when a caller requests a capacity larger than Tokio can represent.
///
/// Dropping the returned [`ClientStream`] or calling [`ClientStream::abort`] immediately fires
/// [`AbortSignal`] and aborts the spawned upstream task so upstream connections and token
/// generation terminate well within the `< 50ms` contract ceiling.
pub fn bridge_stream<F, Fut>(route: GatewayRoute, buffer: usize, spawn_upstream: F) -> ClientStream
where
    F: FnOnce(AbortSignal, mpsc::Sender<Vec<u8>>) -> Fut,
    Fut: Future<Output = ()> + Send + 'static,
{
    let cap = buffer.clamp(1, 64);
    let (abort_handle, abort_signal) = abort_channel();
    let (upstream_tx, mut upstream_rx) = mpsc::channel::<Vec<u8>>(cap);
    let (client_tx, client_rx) = mpsc::channel::<Result<Vec<u8>, ProtocolError>>(cap);

    let mut upstream_task = tokio::spawn(spawn_upstream(abort_signal.clone(), upstream_tx));
    let mut bridge_signal = abort_signal;

    tokio::spawn(async move {
        let mut translator = StreamTranslator::new(route);

        loop {
            let next = tokio::select! {
                biased;
                () = bridge_signal.cancelled() => {
                    upstream_task.abort();
                    return;
                }
                chunk = upstream_rx.recv() => chunk,
            };

            match next {
                Some(chunk) => {
                    let translated = match translator.feed(&chunk) {
                        Ok(Cow::Borrowed(_)) => {
                            if chunk.is_empty() {
                                continue;
                            }
                            Ok(chunk)
                        }
                        Ok(Cow::Owned(bytes)) => {
                            if bytes.is_empty() {
                                continue;
                            }
                            Ok(bytes)
                        }
                        Err(err) => {
                            upstream_task.abort();
                            tokio::select! {
                                biased;
                                () = bridge_signal.cancelled() => {}
                                _ = client_tx.send(Err(err)) => {}
                            };
                            return;
                        }
                    };

                    let sent = tokio::select! {
                        biased;
                        () = bridge_signal.cancelled() => {
                            upstream_task.abort();
                            return;
                        }
                        res = client_tx.send(translated) => res,
                    };

                    if sent.is_err() {
                        upstream_task.abort();
                        return;
                    }
                }
                None => {
                    match translator.finish() {
                        Ok(tail) if !tail.is_empty() => {
                            tokio::select! {
                                biased;
                                () = bridge_signal.cancelled() => {
                                    upstream_task.abort();
                                    return;
                                }
                                _ = client_tx.send(Ok(tail)) => {}
                            };
                        }
                        Ok(_) => {}
                        Err(err) => {
                            upstream_task.abort();
                            tokio::select! {
                                biased;
                                () = bridge_signal.cancelled() => {}
                                _ = client_tx.send(Err(err)) => {}
                            };
                        }
                    }
                    // Publish EOF immediately, but keep cancellation wired while
                    // a producer that dropped its sender finishes socket cleanup.
                    drop(client_tx);
                    tokio::select! {
                        () = bridge_signal.cancelled() => upstream_task.abort(),
                        _ = &mut upstream_task => {}
                    }
                    return;
                }
            }
        }
    });

    ClientStream {
        rx: client_rx,
        _abort: abort_handle,
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::time::{Duration, Instant};

    use kairem_ir::{Dialect, ProtocolCodec, StreamEvent};
    use kairem_sse::{SseDecoder, encode_sse_event};
    use tokio::sync::Notify;

    use super::*;
    use crate::pipeline::codec_for;

    struct DropGuard {
        dropped: Arc<AtomicBool>,
        notify: Arc<Notify>,
    }

    impl Drop for DropGuard {
        fn drop(&mut self) {
            self.dropped.store(true, Ordering::SeqCst);
            self.notify.notify_waiters();
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn drop_client_stream_aborts_infinite_upstream_under_50ms() {
        let dropped = Arc::new(AtomicBool::new(false));
        let dropped_notify = Arc::new(Notify::new());
        let generated_tokens = Arc::new(AtomicUsize::new(0));

        let d_flag = Arc::clone(&dropped);
        let d_notify = Arc::clone(&dropped_notify);
        let tokens = Arc::clone(&generated_tokens);

        let mut stream = bridge_stream(
            GatewayRoute::direct(Dialect::OpenAi, Dialect::OpenAi),
            4,
            move |mut signal, tx| async move {
                let _guard = DropGuard {
                    dropped: d_flag,
                    notify: d_notify,
                };
                loop {
                    tokio::select! {
                        biased;
                        () = signal.cancelled() => break,
                        () = tokio::time::sleep(Duration::from_millis(5)) => {
                            let n = tokens.fetch_add(1, Ordering::SeqCst) + 1;
                            let frame = format!("data: {{\"tok\":{n}}}\n\n").into_bytes();
                            if tx.send(frame).await.is_err() {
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
            .expect("ok chunk");
        assert!(first.starts_with(b"data: "));

        let started = Instant::now();
        drop(stream);

        if !dropped.load(Ordering::SeqCst) {
            tokio::time::timeout(Duration::from_millis(50), dropped_notify.notified())
                .await
                .expect("upstream must drop within 50ms");
        }
        let elapsed = started.elapsed();
        assert!(
            elapsed < Duration::from_millis(50),
            "I-08 violated: abort took {elapsed:?}"
        );
        assert!(dropped.load(Ordering::SeqCst));

        let frozen_count = generated_tokens.load(Ordering::SeqCst);
        tokio::time::sleep(Duration::from_millis(25)).await;
        assert_eq!(
            generated_tokens.load(Ordering::SeqCst),
            frozen_count,
            "upstream kept generating tokens after client drop"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn explicit_abort_kills_uncooperative_upstream_under_50ms() {
        let dropped = Arc::new(AtomicBool::new(false));
        let dropped_notify = Arc::new(Notify::new());
        let tokens = Arc::new(AtomicUsize::new(0));

        let d_flag = Arc::clone(&dropped);
        let d_notify = Arc::clone(&dropped_notify);
        let t_count = Arc::clone(&tokens);

        let mut stream = bridge_stream(
            GatewayRoute::direct(Dialect::OpenAi, Dialect::Anthropic),
            1,
            move |_ignored_signal, tx| async move {
                let _guard = DropGuard {
                    dropped: d_flag,
                    notify: d_notify,
                };
                // Emit one valid OpenAI chunk, then hang ignoring AbortSignal.
                let chunk = b"data: {\"id\":\"1\",\"model\":\"gpt-5\",\"choices\":[{\"delta\":{\"content\":\"hi\"}}]}\n\n".to_vec();
                t_count.fetch_add(1, Ordering::SeqCst);
                let _ = tx.send(chunk).await;
                tokio::time::sleep(Duration::from_secs(60)).await;
                t_count.fetch_add(1, Ordering::SeqCst);
            },
        );

        let translated = stream
            .next_chunk()
            .await
            .expect("first translated chunk")
            .expect("ok");
        assert!(
            std::str::from_utf8(&translated)
                .expect("utf8")
                .contains("event: content_block_delta")
        );

        let started = Instant::now();
        stream.abort();

        if !dropped.load(Ordering::SeqCst) {
            tokio::time::timeout(Duration::from_millis(50), dropped_notify.notified())
                .await
                .expect("uncooperative upstream must be aborted within 50ms");
        }
        let elapsed = started.elapsed();
        assert!(
            elapsed < Duration::from_millis(50),
            "I-08 violated on explicit abort: {elapsed:?}"
        );
        assert!(stream.next_chunk().await.is_none());
        assert_eq!(tokens.load(Ordering::SeqCst), 1);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn bridge_stream_completes_cleanly_across_dialects_and_flushes_eof() {
        let openai_events = vec![
            StreamEvent::TextDelta {
                text: String::from("Hello 🌊"),
            },
            StreamEvent::Done {
                finish_reason: kairem_ir::FinishReason::Stop,
            },
        ];
        let mut wire = Vec::new();
        for ev in &openai_events {
            for (name, data) in codec_for(Dialect::OpenAi)
                .encode_stream_event(ev)
                .expect("encode")
            {
                wire.extend_from_slice(&encode_sse_event(name, &data).expect("sse"));
            }
        }
        wire.extend_from_slice(&encode_sse_event(None, "[DONE]").expect("sse"));
        let trimmed = wire.strip_suffix(b"\n\n").expect("trailing").to_vec();

        let mut stream = bridge_stream(
            GatewayRoute::direct(Dialect::OpenAi, Dialect::Gemini),
            4,
            move |_signal, tx| async move {
                for chunk in trimmed.chunks(3) {
                    if tx.send(chunk.to_vec()).await.is_err() {
                        return;
                    }
                }
            },
        );

        let mut collected = Vec::new();
        while let Some(res) = stream.next_chunk().await {
            collected.extend_from_slice(&res.expect("chunk"));
        }

        let mut dec = SseDecoder::new();
        let mut decoded = Vec::new();
        for frame in dec.feed(&collected).expect("feed") {
            decoded.extend(
                codec_for(Dialect::Gemini)
                    .decode_stream_event(frame.event.as_deref(), frame.data.as_bytes())
                    .expect("decode"),
            );
        }
        if let Some(frame) = dec.finish().expect("finish") {
            decoded.extend(
                codec_for(Dialect::Gemini)
                    .decode_stream_event(frame.event.as_deref(), frame.data.as_bytes())
                    .expect("decode tail"),
            );
        }
        assert_eq!(decoded, openai_events);
    }

    #[tokio::test]
    async fn abort_channel_is_idempotent_and_wakes_all_clones() {
        let (handle, mut sig1) = abort_channel();
        let mut sig2 = sig1.clone();
        assert!(!handle.is_aborted());
        assert!(!sig1.is_aborted());

        let t1 = tokio::spawn(async move {
            sig1.cancelled().await;
            assert!(sig1.is_aborted());
        });
        let t2 = tokio::spawn(async move {
            sig2.cancelled().await;
            assert!(sig2.is_aborted());
        });

        handle.abort();
        handle.abort();
        assert!(handle.is_aborted());

        tokio::time::timeout(Duration::from_millis(50), async {
            t1.await.expect("t1");
            t2.await.expect("t2");
        })
        .await
        .expect("both clones wake immediately");
    }
}
