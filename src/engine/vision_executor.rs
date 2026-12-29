//! An optional, caller-owned executor for large TCP transfers using Vision.
use super::{Flow, IoStream, OutboundKind, Stream};
use crate::meter::Counters;
use std::{
    future::{Future, poll_fn},
    io,
    task::Poll,
};
use tokio::runtime::Handle;
use tokio_util::task::{AbortOnDropHandle, TaskTracker};
use tracing::Instrument;

const HANDOFF_BYTES: u64 = 256 * 1024;

impl Flow {
    fn vision_runtime(&self, _input: &dyn IoStream) -> Option<&Handle> {
        let handle = self.snapshot.cfg.vision_runtime.as_ref()?;
        let out = self.out()?;
        let eligible = match out.kind {
            OutboundKind::Vless => out.vision(),
            #[cfg(feature = "vless-inbound")]
            OutboundKind::Direct => crate::vless::server::is_vision(_input),
            _ => false,
        };
        (eligible && Handle::current().id() != handle.id()).then_some(handle)
    }

    pub(crate) async fn relay(self, incoming: impl IoStream, outgoing: Stream) -> io::Result<()> {
        let Some(runtime) = self.vision_runtime(&incoming).cloned() else {
            return self.relay_inline(incoming, outgoing).await;
        };
        let activity = self.bytes.clone();
        let tasks = self.shared.tasks.clone();
        handoff(&tasks, &runtime, &activity, async move {
            self.relay_inline(incoming, outgoing).await
        })
        .await
    }
}

// The first poll on the destination installs the new waker even when the
// last notification raced with handoff. Never re-open a stream or reconstruct
// its framing state. Keep the parent alive for its admission and stop guards.
async fn handoff(
    tasks: &TaskTracker,
    runtime: &Handle,
    activity: &Counters,
    work: impl Future<Output = io::Result<()>> + Send + 'static,
) -> io::Result<()> {
    let mut work = Box::pin(work);
    if let Some(result) = poll_fn(|cx| {
        if let Poll::Ready(done) = work.as_mut().poll(cx) {
            return Poll::Ready(Some(done));
        }
        let (sent, received) = activity.bytes();
        if sent.saturating_add(received) >= HANDOFF_BYTES {
            Poll::Ready(None)
        } else {
            Poll::Pending
        }
    })
    .await
    {
        return result;
    }
    let job = tasks.spawn_on(
        async move {
            tracing::debug!("Vision bulk relay transferred");
            work.await
        }
        .in_current_span(),
        runtime,
    );
    AbortOnDropHandle::new(job)
        .await
        .map_err(io::Error::other)?
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use std::{
        sync::atomic::{AtomicUsize, Ordering},
        time::Duration,
    };
    use tokio::{runtime::Builder, sync::oneshot, time::timeout};

    fn runtimes<F: Future<Output = io::Result<()>>>(
        test: impl FnOnce(Handle) -> F,
    ) -> io::Result<()> {
        let caller = Builder::new_current_thread().enable_all().build()?;
        let bulk = Builder::new_multi_thread()
            .worker_threads(1)
            .enable_all()
            .build()?;
        caller
            .block_on(async { timeout(Duration::from_secs(5), test(bulk.handle().clone())).await? })
    }

    #[test]
    fn short_transfers_and_ready_results_stay_on_the_caller() -> io::Result<()> {
        runtimes(|runtime| async move {
            let origin = Handle::current().id();
            assert_ne!(origin, runtime.id());
            let tracker = TaskTracker::new();
            let bytes: Arc<Counters> = Arc::default();
            let count = bytes.clone();
            handoff(&tracker, &runtime, &bytes, async move {
                count.sent(HANDOFF_BYTES as usize - 1);
                tokio::task::yield_now().await;
                assert_eq!(Handle::current().id(), origin);
                count.received(1);
                Ok(())
            })
            .await?;
            assert!(tracker.is_empty());
            Ok(())
        })
    }

    #[test]
    fn a_pending_relay_moves_once_without_another_notification() -> io::Result<()> {
        runtimes(|runtime| async move {
            let target = runtime.id();
            let caller = Handle::current().id();
            let tracker = TaskTracker::new();
            let bytes: Arc<Counters> = Arc::default();
            let count = bytes.clone();
            let hits = Arc::new(AtomicUsize::default());
            let moved = hits.clone();
            let mut first = true;
            let res = handoff(&tracker, &runtime, &bytes, async move {
                moved.fetch_add(1, Ordering::Relaxed);
                poll_fn(|_| {
                    if std::mem::take(&mut first) {
                        assert_eq!(Handle::current().id(), caller);
                        count.sent(128 * 1024);
                        count.received(128 * 1024);
                        return Poll::Pending;
                    }
                    assert_eq!(Handle::current().id(), target);
                    Poll::Ready(())
                })
                .await;
                tokio::task::yield_now().await;
                assert_eq!(Handle::current().id(), target);
                Err(io::ErrorKind::ConnectionReset.into())
            })
            .await;
            assert_eq!(res.unwrap_err().kind(), io::ErrorKind::ConnectionReset);
            assert_eq!(hits.load(Ordering::Relaxed), 1);
            assert_eq!(bytes.bytes(), (128 * 1024, 128 * 1024));
            tracker.close();
            tracker.wait().await;
            Ok(())
        })
    }

    #[test]
    fn cancelling_the_parent_releases_the_tracked_child() -> io::Result<()> {
        runtimes(|runtime| async move {
            let tracker = TaskTracker::new();
            let bytes: Arc<Counters> = Arc::default();
            bytes.sent(HANDOFF_BYTES as usize);
            let target = runtime.id();
            let (started, ready) = oneshot::channel();
            let (held, dropped) = oneshot::channel::<()>();
            let mut job = Box::pin(handoff(&tracker, &runtime, &bytes, async move {
                tokio::task::yield_now().await;
                assert_eq!(Handle::current().id(), target);
                let _guard = held;
                started.send(()).unwrap();
                std::future::pending().await
            }));
            tokio::select! {
                result=&mut job=>panic!("relay exited before cancellation: {result:?}"),
                r=ready=>r.unwrap(),
            }
            tracker.close();
            assert_eq!(tracker.len(), 1);
            drop(job);
            tracker.wait().await;
            assert!(dropped.await.is_err());
            Ok(())
        })
    }

    #[test]
    fn old_revisions_keep_the_original_executor_until_their_flows_close() -> io::Result<()> {
        runtimes(|runtime| async move {
            use crate::{Apply, Config, Engine};
            let cfg = Config::builder().build().unwrap();
            assert!(cfg.vision_runtime.is_none());
            let engine =
                Engine::start(cfg.clone().with_vision_relay_runtime(Some(runtime.clone()))).await?;
            let old = engine.shared.live.lock().unwrap().snapshot.clone();
            assert_eq!(old.cfg.vision_runtime.as_ref().unwrap().id(), runtime.id());
            assert!(matches!(
                engine.apply(cfg.with_vision_relay_runtime(None)).await?,
                Apply::Applied(_)
            ));
            let next = engine.shared.live.lock().unwrap().snapshot.clone();
            assert!(next.cfg.vision_runtime.is_none());
            assert_eq!(old.cfg.vision_runtime.as_ref().unwrap().id(), runtime.id());
            drop((old, next));
            engine.shutdown().await;
            Ok(())
        })
    }

    #[test]
    fn a_moved_tcp_stream_preserves_half_close_and_the_reverse_reply() -> io::Result<()> {
        runtimes(|runtime| async move {
            use tokio::{
                io::{AsyncReadExt, AsyncWriteExt},
                net::{TcpListener, TcpStream},
            };
            let listener = TcpListener::bind("127.0.0.1:0").await?;
            let (mut client, (mut relay, _)) = tokio::try_join!(
                TcpStream::connect(listener.local_addr()?),
                listener.accept()
            )?;
            let tracker = TaskTracker::new();
            let bytes = Arc::new(Counters::default());
            let count = bytes.clone();
            let target = runtime.id();
            let (allow_fin, drained) = oneshot::channel();
            let connection = handoff(&tracker, &runtime, &bytes, async move {
                let mut initial = vec![0; HANDOFF_BYTES as usize];
                relay.read_exact(&mut initial).await?;
                assert!(initial.iter().all(|n| *n == 0x5a));
                count.sent(initial.len());
                tokio::task::yield_now().await;
                assert_eq!(Handle::current().id(), target);
                allow_fin.send(()).unwrap();
                assert_eq!(relay.read(&mut [0]).await?, 0);
                relay.write_all(b"reply").await?;
                count.received(5);
                relay.shutdown().await
            });
            let app = async move {
                client
                    .write_all(&vec![0x5a; HANDOFF_BYTES as usize])
                    .await?;
                drained.await.unwrap();
                client.shutdown().await?;
                let mut reply = Vec::new();
                client.read_to_end(&mut reply).await?;
                assert_eq!(reply, b"reply");
                Ok::<_, io::Error>(())
            };
            tokio::try_join!(connection, app)?;
            tracker.close();
            tracker.wait().await;
            assert_eq!(bytes.bytes(), (HANDOFF_BYTES, 5));
            Ok(())
        })
    }

    #[test]
    fn a_stopped_executor_fails_the_same_transfer_without_restarting_it() -> io::Result<()> {
        let caller = Builder::new_current_thread().enable_all().build()?;
        let bulk = Builder::new_multi_thread()
            .worker_threads(1)
            .enable_all()
            .build()?;
        let handle = bulk.handle().clone();
        drop(bulk);
        caller.block_on(async move {
            let tracker = TaskTracker::new();
            let bytes = Arc::new(Counters::default());
            bytes.sent(HANDOFF_BYTES as usize);
            let attempts = Arc::new(AtomicUsize::default());
            let calls = attempts.clone();
            let result = timeout(
                Duration::from_secs(3),
                handoff(&tracker, &handle, &bytes, async move {
                    calls.fetch_add(1, Ordering::Relaxed);
                    std::future::pending().await
                }),
            )
            .await?;
            assert!(result.is_err());
            assert_eq!(attempts.load(Ordering::Relaxed), 1);
            tracker.close();
            timeout(Duration::from_secs(3), tracker.wait()).await?;
            Ok(())
        })
    }
}
