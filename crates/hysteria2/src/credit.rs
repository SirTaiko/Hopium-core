//! Bound the payload actually retained by the QUIC retransmission queues.
//! A stream with nothing to send must not reserve a fraction of the window.
use bytes::{Buf, Bytes};
use quinn::SendStream;
use std::{
    future::Future,
    io,
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    task::{Context, Poll, Waker, ready},
};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio_util::sync::PollSemaphore;

/// A common retransmission budget for a set of client outbounds. An idle
/// connection reserves no payload. Clones share a single 32 MiB pool.
#[cfg(any(target_os = "linux", windows))]
#[derive(Clone)]
pub struct UploadGroup(
    pub(crate) Pool,
    #[cfg(target_os = "linux")] pub(crate) quinn::ReceiveBuffers,
);

#[cfg(any(target_os = "linux", windows))]
impl Default for UploadGroup {
    fn default() -> Self {
        let pool = Pool::new(32 * 1024 * 1024);
        #[cfg(target_os = "linux")]
        let pool = Pool(pool.0, pool.1, Some(Arc::default()));
        Self(
            pool,
            #[cfg(target_os = "linux")]
            Default::default(),
        )
    }
}

#[derive(Clone)]
pub(crate) struct Pool(
    Arc<Semaphore>,
    Option<Arc<Reserve>>,
    #[cfg(target_os = "linux")] Option<Arc<elasticity::Group>>,
);

/// Part of a listener's existing budget. A new response can use this
/// without queuing behind bulk writes from unrelated connections. Once
/// the last reserved bytes drain, bulk writes may borrow the entire pool.
struct Reserve {
    bytes: Arc<Semaphore>,
    capacity: usize,
    starting: AtomicBool,
}

impl Reserve {
    fn try_take(&self, len: usize, first: usize) -> Option<OwnedSemaphorePermit> {
        let available = self.bytes.available_permits();
        if first != 0 {
            self.starting.store(true, Ordering::Relaxed);
        } else if self.starting.load(Ordering::Relaxed) {
            if available != self.capacity {
                return None;
            }
            self.starting.store(false, Ordering::Relaxed);
        }
        let count = if first != 0 { len.min(first) } else { len };
        if available < count {
            return None;
        }
        self.bytes.clone().try_acquire_many_owned(count as u32).ok()
    }
}

impl Pool {
    pub(crate) fn new(bytes: usize) -> Self {
        Self(
            Arc::new(Semaphore::new(bytes)),
            None,
            #[cfg(target_os = "linux")]
            None,
        )
    }

    #[cfg(feature = "server")]
    pub(crate) fn listener(bytes: usize) -> Self {
        // Keep at least two full connection windows in the ordinary FIFO.
        let capacity =
            (bytes / 4).min(bytes.saturating_sub(2 * crate::CONNECTION_SEND_WINDOW as usize));
        if capacity == 0 {
            return Self::new(bytes);
        }
        Self(
            Arc::new(Semaphore::new(bytes - capacity)),
            Some(Arc::new(Reserve {
                bytes: Arc::new(Semaphore::new(capacity)),
                capacity,
                starting: AtomicBool::new(false),
            })),
            #[cfg(target_os = "linux")]
            Some(Arc::new(elasticity::Group::listener(bytes - capacity))),
        )
    }

    pub(crate) fn writer(&self) -> Writer {
        Writer {
            permits: PollSemaphore::new(self.0.clone()),
            queued: None,
            first: 64 * 1024,
            local_limit: 128 * 1024,
            reserve: self.1.clone(),
            waiting: None,
            #[cfg(target_os = "linux")]
            group: self.2.clone(),
            #[cfg(target_os = "linux")]
            bulk: false,
            #[cfg(target_os = "linux")]
            gate: None,
        }
    }
}

pub(crate) struct Writer {
    permits: PollSemaphore,
    queued: Option<u32>,
    first: usize,
    pub(crate) local_limit: usize,
    reserve: Option<Arc<Reserve>>,
    waiting: Option<CreditWait>,
    #[cfg(target_os = "linux")]
    group: Option<Arc<elasticity::Group>>,
    #[cfg(target_os = "linux")]
    bulk: bool,
    #[cfg(target_os = "linux")]
    gate: Option<Box<Admission>>,
}

// Single producer per stream. Owners in Quinn can only decrease this
// count. Do not retain the writer, its task or a connection in an owner.
#[cfg(target_os = "linux")]
#[derive(Default)]
struct Outstanding {
    bytes: std::sync::atomic::AtomicUsize,
    released: Arc<tokio::sync::Notify>,
}

#[cfg(target_os = "linux")]
#[derive(Default)]
struct Admission {
    used: Arc<Outstanding>,
    wait: Option<Pin<Box<dyn Future<Output = ()> + Send + Sync>>>,
    active: bool,
}

#[cfg(target_os = "linux")]
impl Admission {
    const LIMIT: usize = 2 * 512 * 1024;

    fn poll_room(
        &mut self,
        cx: &mut Context<'_>,
        group: &elasticity::Group,
        len: usize,
    ) -> Poll<()> {
        // The entire intended read must fit. Do not turn a full-size
        // transfer into several smaller FIFO requests.
        while self.active
            && group.engaged()
            && self.used.bytes.load(Ordering::Acquire) > Self::LIMIT - len
        {
            if self.wait.is_none() {
                // Both notifications observe notify_waiters from creation.
                // Recheck the predicate before the first poll, closing
                // the race with a final ACK or the group leaving wide.
                let freed = self.used.released.clone().notified_owned();
                let left = group.left.clone().notified_owned();
                self.wait = Some(Box::pin(async move {
                    tokio::select! { biased; _ = freed => (), _ = left => () }
                }));
                continue;
            }
            ready!(self.wait.as_mut().unwrap().as_mut().poll(cx));
            self.wait = None;
        }
        self.wait = None;
        Poll::Ready(())
    }

    fn charge(&self, len: usize) -> Arc<Outstanding> {
        self.used.bytes.fetch_add(len, Ordering::AcqRel);
        self.used.clone()
    }
}

struct CreditWait {
    stopped: Pin<Box<dyn Future<Output = quinn::WriteError> + Send + Sync>>,
    writer: Waker,
}

// The owner stays alive through Bytes::split_to, including selective ACKs.
// A connection handle here would form an ownership cycle.
struct Retained {
    #[cfg(target_os = "linux")]
    group: Option<Arc<elasticity::Group>>,
    bytes: Bytes,
    _permit: OwnedSemaphorePermit,
    #[cfg(target_os = "linux")]
    used: Option<Arc<Outstanding>>,
}

#[cfg(target_os = "linux")]
impl Drop for Retained {
    fn drop(&mut self) {
        if let Some(used) = &self.used {
            used.bytes
                .fetch_sub(self._permit.num_permits(), Ordering::AcqRel);
            used.released.notify_waiters();
        }
        if let Some(g) = &self.group {
            g.retire(&mut self._permit);
        }
    }
}

impl AsRef<[u8]> for Retained {
    fn as_ref(&self) -> &[u8] {
        &self.bytes
    }
}

impl Writer {
    #[cfg(target_os = "linux")]
    pub(crate) fn begin_path(&mut self, near: bool) -> Option<Active> {
        let group = self.group.as_ref()?;
        self.bulk = true;
        if self.reserve.is_some() {
            self.gate.get_or_insert_with(Default::default).active = true;
        }
        Some(group.join_path(&self.permits.clone_inner(), near))
    }
    #[cfg(all(target_os = "linux", test))]
    pub(crate) fn begin_bulk(&mut self) -> Option<Active> {
        self.begin_path(true)
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn bulk_hint(&self) -> impl Fn() -> bool + Send + Sync + Unpin + use<> {
        let group = self.group.clone();
        move || group.as_ref().is_some_and(|g| g.engaged())
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn pause_admission(&mut self) {
        if let Some(gate) = &mut self.gate {
            gate.active = false;
            gate.wait = None;
        }
    }

    pub(crate) fn waiting_for_credit(&self) -> bool {
        #[cfg(target_os = "linux")]
        if self.gate.as_ref().is_some_and(|gate| gate.wait.is_some()) {
            return true;
        }
        self.queued.is_some()
    }

    fn retain(
        &mut self,
        cx: &mut Context<'_>,
        len: usize,
        make: impl FnOnce(usize) -> Bytes,
    ) -> Poll<io::Result<Bytes>> {
        // Each grant covers at most one relay read. This also keeps an
        // unrelated caller supplying a very large chunk from pinning it.
        let len = len.min(self.local_limit);
        // Keep a request that has already joined the shared FIFO, even
        // if wide was entered since then. At most one such request can
        // be outstanding per writer. Only gate new ordinary requests.
        #[cfg(target_os = "linux")]
        let len = if self.first == 0
            && self.queued.is_none()
            && let (Some(gate), Some(group)) = (&mut self.gate, &self.group)
        {
            let len = len.min(Admission::LIMIT);
            ready!(gate.poll_room(cx, group, len));
            len
        } else {
            len
        };
        // Never race two queued acquisitions. Once in the FIFO, wait for
        // that grant even if a separate reservation becomes available.
        // A newly opened short stream need not join the common FIFO
        // while permits are parked. Never bypass a queued acquisition.
        #[cfg(target_os = "linux")]
        if self.first > 56 * 1024
            && self.queued.is_none()
            && self.permits.available_permits() < len
            && let Some(group) = &self.group
            && let Some(permit) = group.start(len.min(self.first - 56 * 1024))
        {
            return Poll::Ready(Ok(Bytes::from_owner(Retained {
                group: Some(group.clone()),
                #[cfg(target_os = "linux")]
                used: None,
                bytes: make(permit.num_permits()),
                _permit: permit,
            })));
        }
        #[cfg(target_os = "linux")]
        let protect = self.first == 0 && self.group.as_ref().is_some_and(|g| g.protect_first());
        #[cfg(not(target_os = "linux"))]
        let protect = false;
        if !protect
            && self.queued.is_none()
            && let Some(reserve) = &self.reserve
            && self.permits.available_permits() < len
            && let Some(permit) = reserve.try_take(len, self.first)
        {
            return Poll::Ready(Ok(Bytes::from_owner(Retained {
                #[cfg(target_os = "linux")]
                group: None,
                #[cfg(target_os = "linux")]
                used: None,
                bytes: make(permit.num_permits()),
                _permit: permit,
            })));
        }
        // Keep our FIFO position on growth and claim any ready grant first.
        let request = *self.queued.get_or_insert(len as u32);
        let permit = match self.permits.poll_acquire_many(cx, request) {
            Poll::Ready(permit) => permit,
            Poll::Pending if len < request as usize => {
                // PollSemaphore replaces the old waiter, returning its partial
                // credit to the queue before polling the smaller request.
                self.queued = Some(len as u32);
                ready!(self.permits.poll_acquire_many(cx, len as u32))
            }
            Poll::Pending => return Poll::Pending,
        };
        self.queued = None;
        let mut permit = permit.ok_or(io::ErrorKind::BrokenPipe)?;
        let len = len.min(permit.num_permits());
        if len < permit.num_permits() {
            drop(permit.split(permit.num_permits() - len));
        }
        Poll::Ready(Ok(Bytes::from_owner(Retained {
            #[cfg(target_os = "linux")]
            group: if self.bulk { self.group.clone() } else { None },
            bytes: make(len),
            #[cfg(target_os = "linux")]
            used: self.gate.as_ref().map(|gate| gate.charge(len)),
            _permit: permit,
        })))
    }

    // A wait for shared credit has no pending Quinn write. Listen for
    // STOP_SENDING or connection loss while unrelated streams hold the pool.
    // Allocate the notification only on actual contention.
    fn retain_for_send(
        &mut self,
        cx: &mut Context<'_>,
        send: &SendStream,
        len: usize,
        make: impl FnOnce(usize) -> Bytes,
    ) -> Poll<io::Result<Bytes>> {
        let result = self.retain(cx, len, make);
        if result.is_ready() {
            self.waiting = None;
            return result;
        }

        let wait = self.waiting.get_or_insert_with(|| {
            let stopped = send.stopped();
            CreditWait {
                stopped: Box::pin(async move {
                    match stopped.await {
                        Ok(Some(code)) => quinn::WriteError::Stopped(code),
                        Ok(None) => quinn::WriteError::ClosedStream,
                        Err(error) => error.into(),
                    }
                }),
                writer: cx.waker().clone(),
            }
        });
        wait.writer.clone_from(cx.waker());
        let error = ready!(wait.stopped.as_mut().poll(cx));
        self.release_wait();
        Poll::Ready(Err(error.into()))
    }

    pub(crate) fn release_wait(&mut self) -> Option<Waker> {
        let wait = self.waiting.take()?;
        #[cfg(target_os = "linux")]
        if let Some(gate) = &mut self.gate {
            gate.wait = None;
        }
        // Drop just this queued acquisition, returning any partial grant.
        // Payload already held for retransmission retains its own permits.
        self.permits = PollSemaphore::new(self.permits.clone_inner());
        self.queued = None;
        Some(wait.writer)
    }

    pub(crate) fn poll_slice(
        &mut self,
        cx: &mut Context<'_>,
        send: &mut SendStream,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let bytes = ready!(
            self.retain_for_send(cx, send, buf.len(), |n| Bytes::copy_from_slice(&buf[..n]))
        )?;
        let n = ready!(send.poll_write_chunks(cx, &mut [bytes]))?.bytes;
        self.first = self.first.saturating_sub(n);
        Poll::Ready(Ok(n))
    }
}

pub(crate) fn poll_chunk(
    cx: &mut Context<'_>,
    send: &mut SendStream,
    credit: &mut Option<Writer>,
    chunk: &mut Bytes,
) -> Poll<io::Result<usize>> {
    let n = if let Some(writer) = credit {
        let bytes = ready!(writer.retain_for_send(cx, send, chunk.len(), |n| {
            // External callers may supply a whole file. Do not retain it
            // just to retransmit a small prefix.
            if chunk.len() > n * 2 {
                Bytes::copy_from_slice(&chunk[..n])
            } else {
                chunk.slice(..n)
            }
        }))?;
        // A pending/failed write drops the reservation and leaves the caller's
        // bytes alone. A partial write retains the backing block until ACK.
        let n = ready!(send.poll_write_chunks(cx, &mut [bytes]))?.bytes;
        writer.first = writer.first.saturating_sub(n);
        chunk.advance(n);
        n
    } else {
        ready!(send.poll_write_chunks(cx, std::slice::from_mut(chunk)))?.bytes
    };
    Poll::Ready(Ok(n))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{future::poll_fn, task::Waker};

    #[cfg(feature = "server")]
    #[tokio::test]
    async fn exhausted_reserve_preserves_fifo_and_cancellation_returns_partial_grant() {
        let minimum = 2 * crate::CONNECTION_SEND_WINDOW as usize;
        assert!(Pool::listener(minimum).1.is_none());
        let pool = Pool::listener(minimum * 2);
        let reserve = pool.1.as_ref().unwrap();
        let normal = pool.0.available_permits();
        let held = pool
            .0
            .clone()
            .try_acquire_many_owned((normal - 64) as u32)
            .unwrap();
        let reserved = reserve
            .bytes
            .clone()
            .try_acquire_many_owned(reserve.capacity as u32)
            .unwrap();
        let mut cx = Context::from_waker(Waker::noop());
        let make = |n| Bytes::from(vec![1; n]);
        let mut bulk = pool.writer();
        bulk.first = 0;
        let mut short = pool.writer();
        assert!(bulk.retain(&mut cx, 8192, make).is_pending());
        assert!(short.retain(&mut cx, 64, make).is_pending());
        drop(reserved);
        // A refund cannot replace the older queued acquisition.
        assert!(bulk.retain(&mut cx, 8192, make).is_pending());
        assert!(short.retain(&mut cx, 64, make).is_pending());
        drop(bulk);
        let Poll::Ready(Ok(bytes)) = short.retain(&mut cx, 64, make) else {
            panic!("cancelled reservation stranded the next writer");
        };
        assert_eq!(bytes.len(), 64);
        assert_eq!(pool.0.available_permits(), 0);
        drop((held, short, bytes));
        assert_eq!(pool.0.available_permits(), normal);
        assert_eq!(reserve.bytes.available_permits(), reserve.capacity);
    }

    #[cfg(feature = "server")]
    #[test]
    fn short_loan_uses_only_the_remaining_prefix_and_never_charges_the_client() {
        let pool = Pool::listener(64 * 1024 * 1024);
        let reserve = pool.1.as_ref().unwrap();
        let _held = pool
            .0
            .clone()
            .try_acquire_many_owned(pool.0.available_permits() as u32)
            .unwrap();
        let mut writer = pool.writer();
        writer.first = 123;
        let mut cx = Context::from_waker(Waker::noop());
        let Poll::Ready(Ok(bytes)) = writer.retain(&mut cx, 4096, |n| Bytes::from(vec![3; n]))
        else {
            panic!("no first block");
        };
        assert_eq!(bytes.len(), 123);
        assert_eq!(reserve.bytes.available_permits(), reserve.capacity - 123);
        drop(bytes);
        assert_eq!(reserve.bytes.available_permits(), reserve.capacity);
        assert!(Pool::new(32 * 1024 * 1024).writer().reserve.is_none());
    }

    #[cfg(feature = "server")]
    #[tokio::test]
    async fn listener_reserve_is_bounded_and_lent_back_after_ack() {
        let budget = 64 * 1024 * 1024;
        let pool = Pool::listener(budget);
        let reserve = pool.1.as_ref().unwrap();
        let normal = pool.0.available_permits();
        assert_eq!(normal + reserve.capacity, budget);
        let held = pool
            .0
            .clone()
            .acquire_many_owned(normal as u32)
            .await
            .unwrap();
        let mut bulk = pool.writer();
        bulk.first = 0;
        let mut first = pool.writer();
        let mut cx = Context::from_waker(Waker::noop());
        let make = |n| Bytes::from(vec![7; n]);
        let Poll::Ready(Ok(reply)) = first.retain(&mut cx, 512, make) else {
            panic!("new stream queued behind a full ordinary pool");
        };
        assert_eq!(reserve.bytes.available_permits(), reserve.capacity - 512);
        assert!(bulk.retain(&mut cx, 128 * 1024, make).is_pending());
        let keep = reply.slice(..1);
        drop((reply, first));
        assert_eq!(reserve.bytes.available_permits(), reserve.capacity - 512);
        drop(keep);
        assert_eq!(reserve.bytes.available_permits(), reserve.capacity);
        assert!(bulk.retain(&mut cx, 128 * 1024, make).is_pending());
        let mut other = pool.writer();
        other.first = 0;
        let Poll::Ready(Ok(loan)) = other.retain(&mut cx, 128 * 1024, make) else {
            panic!("idle reserve unavailable to an established stream");
        };
        assert_eq!(
            reserve.bytes.available_permits(),
            reserve.capacity - loan.len()
        );
        drop((loan, held, bulk, other));
        assert_eq!(
            pool.0.available_permits() + reserve.bytes.available_permits(),
            budget
        );
    }

    #[tokio::test(start_paused = true)]
    async fn smaller_retry_can_use_credit_without_waiting_for_the_old_size() {
        let pool = Pool::new(512);
        let held = pool.0.clone().acquire_many_owned(448).await.unwrap();
        let mut writer = pool.writer();
        let mut cx = Context::from_waker(Waker::noop());
        assert!(writer.retain(&mut cx, 128, |_| unreachable!()).is_pending());

        let block = tokio::time::timeout(
            std::time::Duration::from_secs(1),
            poll_fn(|cx| writer.retain(cx, 64, |n| Bytes::from(vec![7; n]))),
        )
        .await
        .expect("smaller retry stalled behind its own previous reservation")
        .unwrap();
        assert_eq!(block.len(), 64);
        assert_eq!(pool.0.available_permits(), 0);
        drop(block);
        assert_eq!(pool.0.available_permits(), 64);
        drop(held);
        assert_eq!(pool.0.available_permits(), 512);
    }

    #[tokio::test(start_paused = true)]
    async fn shrinking_an_unfilled_request_wakes_the_next_writer() {
        let pool = Pool::new(128);
        let held = pool.0.clone().acquire_many_owned(64).await.unwrap();
        let mut first = pool.writer();
        let mut next = pool.writer();
        let mut cx = Context::from_waker(Waker::noop());
        assert!(first.retain(&mut cx, 128, |_| unreachable!()).is_pending());
        // A separate task must be woken by the released partial grant. Do
        // not drive its waiter manually after shrinking the first request.
        let (queued, registered) = tokio::sync::oneshot::channel();
        let neighbor = tokio::spawn(async move {
            let make = |n| Bytes::from(vec![1; n]);
            let mut request = std::pin::pin!(poll_fn(|cx| next.retain(cx, 64, make)));
            assert!(futures_util::poll!(&mut request).is_pending());
            queued.send(()).unwrap();
            request.await.unwrap()
        });
        registered.await.unwrap();
        assert!(first.retain(&mut cx, 32, |_| unreachable!()).is_pending());
        let granted = tokio::time::timeout(std::time::Duration::from_secs(1), neighbor)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(granted.len(), 64);
        drop(granted);
        assert_eq!(pool.0.available_permits(), 32);
        drop(first);
        assert_eq!(pool.0.available_permits(), 64);
        drop(held);
        assert_eq!(pool.0.available_permits(), 128);
    }

    #[tokio::test]
    async fn resized_write_keeps_its_turn_and_charges_only_the_new_prefix() {
        for size in [64, 256] {
            let pool = Pool::new(512);
            let held = pool.0.clone().acquire_many_owned(512).await.unwrap();
            let mut first = pool.writer();
            let mut next = pool.writer();
            let mut cx = Context::from_waker(Waker::noop());
            assert!(first.retain(&mut cx, 128, |_| unreachable!()).is_pending());
            assert!(next.retain(&mut cx, 512, |_| unreachable!()).is_pending());
            drop(held);
            // The ring can grow while queued. AsyncWrite also permits the
            // caller to cancel and supply a different, shorter buffer.
            let data = Bytes::from(vec![7; size]);
            let Poll::Ready(Ok(mut block)) = first.retain(&mut cx, size, |len| data.slice(..len))
            else {
                panic!("resizing lost the first writer's place");
            };
            assert_eq!(block, data.slice(..size.min(128)));
            drop(next);
            assert_eq!(pool.0.available_permits(), 512 - block.len());
            // Selective ACKs can release both edges before the middle.
            let charged = block.len();
            drop(block.split_to(13));
            drop(block.split_off(5));
            drop(first);
            assert_eq!(pool.0.available_permits(), 512 - charged);
            drop(block);
            assert_eq!(pool.0.available_permits(), 512);
        }
    }

    #[tokio::test]
    async fn crossing_peer_thresholds_only_charges_retained_payload() {
        let total = 1024 * 1024;
        let pool = Pool::new(total);
        let other = Pool::new(total);
        let mut fast = pool.writer();
        let mut slow = Vec::new();
        for n in [1, 8, 9, 32, 33, 125, 512, 1000, 1024, 125, 32, 8, 0] {
            slow.truncate(n);
            while slow.len() < n {
                let mut writer = pool.writer();
                let held = poll_fn(|cx| writer.retain(cx, 128, |_| Bytes::from_static(&[1; 128])))
                    .await
                    .unwrap();
                slow.push((writer, held));
            }
            let bulk = poll_fn(|cx| fast.retain(cx, 128 * 1024, |len| Bytes::from(vec![2; len])))
                .await
                .unwrap();
            assert_eq!(pool.0.available_permits(), total - 128 * n - bulk.len());
            assert_eq!(other.0.available_permits(), total);
            drop(bulk);
            assert_eq!(pool.0.available_permits(), total - 128 * n);
        }
    }

    #[tokio::test]
    async fn reservations_follow_retained_slices_not_stream_or_writer_lifetimes() {
        let pool = Pool::new(1024);
        let mut writer = pool.writer();
        let data = Bytes::from_static(&[9; 1024]);
        let mut block = poll_fn(|cx| writer.retain(cx, 1024, |n| data.slice(..n)))
            .await
            .unwrap();
        assert_eq!(block.as_ptr(), data.as_ptr());
        let prefix = block.split_to(256);
        drop(block);
        drop(writer);
        assert_eq!(pool.0.available_permits(), 0);
        let mut other = pool.writer();
        assert!(
            other
                .retain(
                    &mut Context::from_waker(Waker::noop()),
                    10,
                    |_| unreachable!()
                )
                .is_pending()
        );
        drop(prefix);
        let small = poll_fn(|cx| other.retain(cx, 10, |n| data.slice(..n)))
            .await
            .unwrap();
        assert_eq!(pool.0.available_permits(), 1014);
        drop(small);
        assert_eq!(pool.0.available_permits(), 1024);
    }

    #[tokio::test]
    async fn cancelling_a_queued_writer_returns_its_credit_to_the_next_peer() {
        let pool = Pool::new(1024);
        let idle: Vec<_> = (0..1000).map(|_| pool.writer()).collect();
        let mut fast = pool.writer();
        let bytes = poll_fn(|cx| fast.retain(cx, 900, |n| Bytes::from(vec![1; n])))
            .await
            .unwrap();
        let mut waiting = pool.writer();
        let mut next = pool.writer();
        let mut cx = Context::from_waker(Waker::noop());
        assert!(
            waiting
                .retain(&mut cx, 512, |_| unreachable!())
                .is_pending()
        );
        assert!(next.retain(&mut cx, 64, |_| unreachable!()).is_pending());
        drop(waiting);
        let small = poll_fn(|cx| next.retain(cx, 64, |n| Bytes::from(vec![2; n])))
            .await
            .unwrap();
        assert_eq!(pool.0.available_permits(), 60);
        drop((idle, small, bytes));
        assert_eq!(pool.0.available_permits(), 1024);
    }

    #[cfg(all(feature = "server", any(target_os = "linux", windows)))]
    pub(super) fn loopback(
        size: usize,
        window: u32,
    ) -> io::Result<(Pool, crate::ClientConfig, crate::Server)> {
        use crate::{ClientConfig, Server, ServerConfig};
        use std::net::Ipv4Addr;
        let pair = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let pem = pair.cert.pem();
        let auth = fastrand::u64(..).to_string();
        let server = Server::bind(
            (Ipv4Addr::LOCALHOST, 0).into(),
            ServerConfig::new(&pem, &pair.signing_key.serialize_pem(), vec![auth.clone()])?
                .with_quic_stream_receive_window(window)?,
        )?;
        let pool = Pool::new(size);
        let config = ClientConfig::new(
            Ipv4Addr::LOCALHOST.to_string(),
            server.local_addr()?.port(),
            "localhost".into(),
            auth,
            Some(pem),
        )?
        .with_upload_group(UploadGroup(
            pool.clone(),
            #[cfg(target_os = "linux")]
            Default::default(),
        ));
        Ok((pool, config, server))
    }

    #[cfg(all(feature = "server", any(target_os = "linux", windows)))]
    async fn cancel_credit_wait(server_writes: bool, disconnect: bool) -> io::Result<()> {
        use crate::Request;
        use std::time::Duration;
        use tokio::io::AsyncWriteExt;

        let (_, config, server) = loopback(512, crate::STREAM_RECEIVE_WINDOW)?;
        let client = config.connect().await?;
        let mut local = client.open_tcp_fast("127.0.0.1:8080").await?;
        let Request::Tcp(req) = server.accept().await? else {
            panic!("expected TCP");
        };
        let remote = req.accept().await?;
        poll_fn(|cx| local.recv.poll_confirm(cx)).await?;
        let (mut writer, mut reader) = if server_writes {
            (remote, local)
        } else {
            (local, remote)
        };

        // Other streams retain all but 64 bytes. Nothing will release their
        // credit during this test. Only QUIC can notify the blocked writer.
        let credit = writer.credit.as_ref().unwrap();
        let _reserved = credit.reserve.as_ref().map(|reserve| {
            reserve
                .bytes
                .clone()
                .try_acquire_many_owned(reserve.capacity as u32)
                .unwrap()
        });
        let pool = credit.permits.clone_inner();
        let size = pool.available_permits();
        let held = pool
            .clone()
            .acquire_many_owned((size - 64) as u32)
            .await
            .unwrap();
        let (tx, rx) = tokio::sync::oneshot::channel();
        let task = tokio::spawn(async move {
            let mut chunk = Bytes::from(vec![9; 128]);
            let error = {
                let mut write = std::pin::pin!(async {
                    if server_writes {
                        poll_fn(|cx| writer.poll_write_chunk(cx, &mut chunk)).await
                    } else {
                        writer.write(&chunk).await
                    }
                });
                assert!(futures_util::poll!(write.as_mut()).is_pending());
                tx.send(()).unwrap();
                write.await.unwrap_err()
            };
            assert_eq!(chunk, &[9; 128][..]);
            (error, writer)
        });
        rx.await.unwrap();
        assert_eq!(pool.available_permits(), 0);
        if disconnect {
            drop(server);
        } else {
            reader.recv.confirmed().stop(7u32.into()).unwrap();
        }

        let (error, writer) = tokio::time::timeout(Duration::from_secs(2), task)
            .await
            .expect("blocked writer waited for unrelated pool credit")
            .unwrap();
        assert_eq!(
            error.kind(),
            if disconnect {
                io::ErrorKind::NotConnected
            } else {
                io::ErrorKind::ConnectionReset
            }
        );
        assert!(!writer.credit.as_ref().unwrap().waiting_for_credit());
        assert_eq!(pool.available_permits(), 64);
        drop(held);
        assert_eq!(pool.available_permits(), size);
        Ok(())
    }

    #[cfg(all(feature = "server", any(target_os = "linux", windows)))]
    #[tokio::test]
    async fn peer_stop_interrupts_server_chunk_credit_wait() -> io::Result<()> {
        cancel_credit_wait(true, false).await
    }

    #[cfg(all(feature = "server", any(target_os = "linux", windows)))]
    #[tokio::test]
    async fn peer_stop_interrupts_client_slice_credit_wait() -> io::Result<()> {
        cancel_credit_wait(false, false).await
    }

    #[cfg(all(feature = "server", any(target_os = "linux", windows)))]
    #[tokio::test]
    async fn connection_close_interrupts_client_credit_wait() -> io::Result<()> {
        cancel_credit_wait(false, true).await
    }

    #[cfg(all(feature = "server", any(target_os = "linux", windows)))]
    #[tokio::test]
    async fn fast_open_drops_transport_waiter_on_confirmation_or_fin() -> io::Result<()> {
        use tokio::io::AsyncWriteExt;

        const BLOCK: usize = 128 * 1024;
        let (_, config, server) = loopback(8 * BLOCK, (2 * BLOCK) as u32)?;
        let client = config.connect().await?;
        for finish_first in [false, true] {
            let mut local = client.open_tcp_fast("127.0.0.1:8080").await?;
            let crate::Request::Tcp(req) = server.accept().await? else {
                panic!("expected TCP");
            };
            let mut cx = Context::from_waker(Waker::noop());
            let mut data = Bytes::from(vec![1; 3 * BLOCK]);
            while let Poll::Ready(n) = local.poll_write_chunk(&mut cx, &mut data) {
                assert_ne!(n?, 0);
            }
            assert!(matches!(
                local.recv,
                crate::Receive::Opening {
                    blocked: Some(_),
                    ..
                }
            ));
            if finish_first {
                local.shutdown().await?;
                assert!(matches!(
                    local.recv,
                    crate::Receive::Opening { blocked: None, .. }
                ));
            }
            let _remote = req.accept().await?;
            poll_fn(|cx| local.recv.poll_confirm(cx)).await?;
            assert!(matches!(local.recv, crate::Receive::Ready(_)));
        }
        Ok(())
    }

    #[cfg(all(feature = "server", any(target_os = "linux", windows)))]
    #[tokio::test]
    async fn rejected_fast_open_interrupts_cancelled_credit_wait() -> io::Result<()> {
        use crate::Request;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let (pool, config, server) = loopback(512, crate::STREAM_RECEIVE_WINDOW)?;
        let client = config.connect().await?;
        let mut local = client.open_tcp_fast("127.0.0.1:8080").await?;
        let Request::Tcp(req) = server.accept().await? else {
            panic!("expected TCP");
        };
        let held = pool.0.clone().acquire_many_owned(448).await.unwrap();
        {
            let mut write = std::pin::pin!(local.write(&[9; 128]));
            assert!(futures_util::poll!(write.as_mut()).is_pending());
        }
        assert_eq!(pool.0.available_permits(), 0);
        req.reject().await?;
        assert_eq!(
            local.read_u8().await.unwrap_err().kind(),
            io::ErrorKind::ConnectionRefused
        );
        // Even if the caller retains the stream, this write cannot resume.
        assert_eq!(pool.0.available_permits(), 64);
        assert_eq!(
            local.write(b"more").await.unwrap_err().kind(),
            io::ErrorKind::ConnectionAborted
        );
        drop(held);
        assert_eq!(pool.0.available_permits(), 512);
        Ok(())
    }

    #[cfg(all(feature = "server", target_os = "linux"))]
    #[tokio::test]
    async fn relay_eof_releases_queued_credit_before_reverse_fin() -> io::Result<()> {
        use crate::Request;
        use std::time::Duration;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        tokio::time::timeout(Duration::from_secs(10), async {
            let (pool, config, server) = loopback(512, crate::STREAM_RECEIVE_WINDOW)?;
            let client = config.connect().await?;
            let mut stream = client.open_tcp_fast("127.0.0.1:8080").await?;
            let Request::Tcp(req) = server.accept().await? else {
                panic!("expected TCP");
            };
            let mut peer = req.accept().await?;
            let held = pool.0.clone().acquire_many_owned(448).await.unwrap();
            {
                let mut write = std::pin::pin!(stream.write(&[9; 128]));
                assert!(futures_util::poll!(write.as_mut()).is_pending());
            }
            assert!(stream.credit.as_ref().unwrap().waiting_for_credit());
            let (out, mut reader) = tokio::io::duplex(16);
            let relay = stream.relay_tcp(tokio::io::empty(), out, |_| {}, |_| {});
            let observe = async {
                assert_eq!(peer.read(&mut [0u8; 1]).await?, 0);
                let free = pool
                    .0
                    .clone()
                    .try_acquire_many_owned(64)
                    .expect("relay sent FIN but still holds the cancelled reservation");
                assert_eq!(pool.0.available_permits(), 0);
                drop(free);
                peer.write_all(b"r").await?;
                peer.shutdown().await?;
                assert_eq!(reader.read_u8().await?, b'r');
                assert_eq!(reader.read(&mut [0u8; 1]).await?, 0);
                Ok::<(), io::Error>(())
            };
            tokio::try_join!(relay, observe)?;
            assert_eq!(pool.0.available_permits(), 64);
            drop(held);
            assert_eq!(pool.0.available_permits(), 512);
            Ok::<(), io::Error>(())
        })
        .await?
    }

    #[cfg(all(feature = "server", any(target_os = "linux", windows)))]
    #[tokio::test]
    async fn partial_quic_write_keeps_the_block_charged_until_ack() -> io::Result<()> {
        use crate::Request;
        use std::time::Duration;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        const BLOCK: usize = 128 * 1024;
        tokio::time::timeout(Duration::from_secs(10), async {
            let (pool, config, server) = loopback(3 * BLOCK, (2 * BLOCK) as u32)?;
            let client = config.connect().await?;
            let mut writer = client.open_tcp_fast("127.0.0.1:8080").await?;
            let Request::Tcp(req) = server.accept().await? else {
                panic!("expected TCP");
            };
            let mut reader = req.accept().await?;
            let data = Bytes::from((0..3 * BLOCK).map(|i| (i % 251) as u8).collect::<Vec<_>>());
            let mut tail = data.clone();
            {
                // The request header occupies part of the second block's
                // flow credit. No driver can run between these polls.
                let mut cx = Context::from_waker(Waker::noop());
                assert!(matches!(
                    writer.poll_write_chunk(&mut cx, &mut tail),
                    Poll::Ready(Ok(BLOCK))
                ));
                let Poll::Ready(Ok(n)) = writer.poll_write_chunk(&mut cx, &mut tail) else {
                    panic!("expected a partial write");
                };
                assert!((1..BLOCK).contains(&n));
                assert!(writer.poll_write_chunk(&mut cx, &mut tail).is_pending());
                assert!(!writer.credit.as_ref().unwrap().waiting_for_credit());
                assert_eq!(tail, data.slice(BLOCK + n..));
                assert_eq!(pool.0.available_permits(), BLOCK);
            }
            let mut received = Vec::new();
            tokio::try_join!(
                async {
                    while !tail.is_empty() {
                        assert_ne!(
                            poll_fn(|cx| writer.poll_write_chunk(cx, &mut tail)).await?,
                            0
                        );
                    }
                    writer.shutdown().await
                },
                reader.read_to_end(&mut received)
            )?;
            assert_eq!(received, data);
            assert_eq!(writer.send.stopped().await.map_err(io::Error::other)?, None);
            assert_eq!(pool.0.available_permits(), 3 * BLOCK);
            Ok(())
        })
        .await?
    }

    #[cfg(all(feature = "server", any(target_os = "linux", windows)))]
    #[tokio::test]
    async fn quic_ack_reset_and_cancelled_write_return_credit_without_closing_readers()
    -> io::Result<()> {
        use crate::Request;
        use std::time::Duration;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        const SIZE: usize = 64 * 1024;
        tokio::time::timeout(Duration::from_secs(10), async {
            let (pool, config, server) = loopback(SIZE, crate::STREAM_RECEIVE_WINDOW)?;
            let open = || async {
                let client = config.connect().await?;
                let stream = client.open_tcp_fast("127.0.0.1:8080").await?;
                let Request::Tcp(req) = server.accept().await? else {
                    panic!("expected a TCP request")
                };
                Ok::<_, io::Error>((stream, req.accept().await?))
            };
            let (mut first, mut a) = open().await?;
            let (mut other, mut b) = open().await?;
            let (mut last, _c) = open().await?;
            // Cancel an actual AsyncWriteExt::write and retry on the same stream.
            let held_credit = pool
                .0
                .clone()
                .acquire_many_owned((SIZE - 64) as u32)
                .await
                .unwrap();
            {
                let mut cancelled = std::pin::pin!(first.write(&[9; 128]));
                assert!(futures_util::poll!(&mut cancelled).is_pending());
            }
            assert_eq!(first.write(&[7; 64]).await?, 64);
            drop(held_credit);
            let mut prefix = [0; 64];
            a.read_exact(&mut prefix).await?;
            assert_eq!(prefix, [7; 64]);
            drop(
                pool.0
                    .clone()
                    .acquire_many_owned(SIZE as u32)
                    .await
                    .unwrap(),
            );
            // No yield between these polls on the single-threaded runtime.
            // The first write is accepted by QUIC but cannot yet be ACKed.
            let mut chunk = Bytes::from(vec![37; SIZE]);
            let mut held = Bytes::from_static(b"unchanged");
            {
                let mut cx = Context::from_waker(Waker::noop());
                assert!(matches!(
                    first.poll_write_chunk(&mut cx, &mut chunk),
                    Poll::Ready(Ok(SIZE))
                ));
                assert!(chunk.is_empty());
                assert_eq!(pool.0.available_permits(), 0);
                assert!(other.poll_write_chunk(&mut cx, &mut held).is_pending());
                assert!(other.credit.as_ref().unwrap().waiting_for_credit());
            }
            assert_eq!(held, "unchanged");
            other.shutdown().await?;
            assert!(other.credit.is_none());
            assert_eq!(b.read(&mut [0]).await?, 0);
            b.write_all(b"r").await?;
            assert_eq!(other.read_u8().await?, b'r');
            first.shutdown().await?;
            let mut body = Vec::new();
            a.read_to_end(&mut body).await?;
            assert_eq!(body, vec![37; SIZE]);
            assert_eq!(first.send.stopped().await.map_err(io::Error::other)?, None);
            assert_eq!(pool.0.available_permits(), SIZE);
            let body = vec![13; SIZE];
            assert_eq!(last.write(&body).await?, SIZE);
            assert_eq!(pool.0.available_permits(), 0);
            last.send.reset(0u32.into()).map_err(io::Error::other)?;
            let permit = pool
                .0
                .clone()
                .acquire_many_owned(SIZE as u32)
                .await
                .unwrap();
            drop(permit);
            assert_eq!(pool.0.available_permits(), SIZE);
            Ok(())
        })
        .await?
    }
}

// Linux, shared client SOCKS only. A single upload can still use the
// original pool. With many producers, keep less local payload waiting
// behind QUIC. Park permits returned by queues, without jumping FIFO.
#[cfg(target_os = "linux")]
mod elasticity {
    use super::*;
    use std::sync::Mutex;

    const ENTER: usize = 32;
    const LEAVE: usize = 24;
    const PARK: usize = 24 * 1024 * 1024;

    #[derive(Default)]
    struct State {
        writers: usize,
        distant: usize,
        busy: bool,
        held: Option<OwnedSemaphorePermit>,
    }

    #[derive(Default)]
    pub(super) struct Group {
        listener_park: Option<usize>,
        wide: AtomicBool,
        state: Mutex<State>,
        collecting: AtomicBool,
        pub(super) left: Arc<tokio::sync::Notify>,
    }

    // One guard per active upload half. Never store a connection here.
    pub(crate) struct Active(Arc<Group>, Arc<Semaphore>, bool);

    impl Active {
        // A 10 Gbit/s source can use the entire 8 MiB reduced allowance in
        // 6.7 ms. Do not retain it if even one active producer is distant.
        // Re-evaluate the moving RTT as well, since the low-water mark can
        // survive a path change.
        pub(crate) fn near((min, current): (std::time::Duration, std::time::Duration)) -> bool {
            !min.is_zero()
                && min <= std::time::Duration::from_millis(6)
                && current <= std::time::Duration::from_millis(24)
        }
        pub(crate) const RECHECK: usize = 1024 * 1024;
        pub(crate) fn update(&mut self, near: bool) {
            if near == self.2 {
                return;
            }
            let mut s = self.0.state.lock().unwrap();
            if near {
                s.distant -= 1;
            } else {
                s.distant += 1;
            }
            self.2 = near;
            self.0.refresh(s, &self.1);
        }

        pub(crate) fn wide(&self) -> bool {
            self.0.wide.load(Ordering::Acquire)
        }

        // Keep polling the same read. A writer that stopped sending must not
        // hold the whole group in the bulk regime until TCP close.
        pub(crate) async fn read<F: Future>(
            active: &mut Option<Self>,
            until_bulk: &mut usize,
            read: F,
        ) -> F::Output {
            if active.is_none() {
                return read.await;
            }
            tokio::pin!(read);
            match tokio::time::timeout(std::time::Duration::from_secs(1), read.as_mut()).await {
                Ok(value) => value,
                Err(_) => {
                    active.take();
                    *until_bulk = Self::WARMUP;
                    read.await
                }
            }
        }

        pub(crate) const WARMUP: usize = 256 * 1024;
    }

    impl Group {
        pub(super) fn engaged(&self) -> bool {
            self.wide.load(Ordering::Acquire)
        }
        #[cfg(feature = "server")]
        pub(super) fn listener(ordinary: usize) -> Self {
            let target = 8usize * 1024 * 1024;
            Self {
                listener_park: Some(ordinary.saturating_sub(target)),
                ..Self::default()
            }
        }
        fn parked_bytes(&self) -> usize {
            self.listener_park.unwrap_or(PARK)
        }
        pub(super) fn protect_first(&self) -> bool {
            self.listener_park.is_some() && self.wide.load(Ordering::Acquire)
        }

        #[cfg(test)]
        pub(super) fn join(self: &Arc<Self>, pool: &Arc<Semaphore>) -> Active {
            self.join_path(pool, true)
        }

        pub(super) fn join_path(self: &Arc<Self>, pool: &Arc<Semaphore>, near: bool) -> Active {
            let mut s = self.state.lock().unwrap();
            s.writers += 1;
            if !near {
                s.distant += 1;
            }
            self.refresh(s, pool);
            Active(self.clone(), pool.clone(), near)
        }
        fn refresh(&self, mut s: std::sync::MutexGuard<'_, State>, pool: &Arc<Semaphore>) {
            let was_busy = s.busy;
            let released = self.adjust(&mut s, pool);
            let left = was_busy && !s.busy;
            drop(s);
            drop(released);
            if left {
                self.left.notify_waiters();
            }
        }

        // Never drop parked permits under the mutex: their release can
        // schedule an already waiting future, including on another runtime.
        fn adjust(&self, s: &mut State, pool: &Arc<Semaphore>) -> Option<OwnedSemaphorePermit> {
            if s.busy && (s.writers <= LEAVE || s.distant != 0) {
                s.busy = false;
                self.wide.store(false, Ordering::Release);
                self.collecting.store(false, Ordering::Release);
                return s.held.take();
            }
            if s.writers >= ENTER && !s.busy && s.distant == 0 {
                s.busy = true;
                self.wide.store(true, Ordering::Release);
                let n = pool.available_permits().min(self.parked_bytes());
                if n != 0 {
                    s.held = pool.clone().try_acquire_many_owned(n as u32).ok();
                }
                let held = s.held.as_ref().map_or(0, |p| p.num_permits());
                self.collecting
                    .store(held < self.parked_bytes(), Ordering::Release);
            }
            None
        }

        pub(super) fn start(&self, len: usize) -> Option<OwnedSemaphorePermit> {
            let mut s = self.state.lock().unwrap();
            if self.listener_park.is_some() {
                return None;
            }
            let held = s.held.as_mut()?;
            if len == 0 || held.num_permits() < (PARK - 1024 * 1024) + len {
                return None;
            }
            let permit = held.split(len)?;
            self.collecting.store(true, Ordering::Release);
            Some(permit)
        }

        pub(super) fn retire(&self, permit: &mut OwnedSemaphorePermit) {
            if !self.collecting.load(Ordering::Acquire) {
                return;
            }
            let mut s = self.state.lock().unwrap();
            if !s.busy {
                return;
            }
            let remaining = self.parked_bytes() - s.held.as_ref().map_or(0, |p| p.num_permits());
            let n = remaining.min(permit.num_permits());
            if n != 0 {
                let part = permit.split(n).expect("bounded by this permit");
                if let Some(held) = s.held.as_mut() {
                    held.merge(part);
                } else {
                    s.held = Some(part);
                }
            }
            if remaining == n {
                self.collecting.store(false, Ordering::Release);
            }
        }
    }

    impl Drop for Active {
        fn drop(&mut self) {
            let mut s = self.0.state.lock().unwrap();
            s.writers -= 1;
            if !self.2 {
                s.distant -= 1;
            }
            self.0.refresh(s, &self.1);
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        const MIB: usize = 1024 * 1024;

        #[tokio::test]
        async fn starts_borrow_only_one_mib_and_release_once() {
            let pool = UploadGroup::default().0;
            let tx = pool.0.clone();
            let ctrl = pool.2.as_ref().unwrap();
            let live: Vec<_> = (0..ENTER).map(|_| ctrl.join(&tx)).collect();
            let bulk = tx.clone().try_acquire_many_owned((8 * MIB) as u32).unwrap();
            let mut cx = Context::from_waker(Waker::noop());
            let make = |n| Bytes::from(vec![2; n]);
            let mut waiting = pool.writer();
            waiting.first = 0;
            assert!(waiting.retain(&mut cx, 4096, make).is_pending());
            let mut starts = Vec::new();
            for _ in 0..128 {
                let mut w = pool.writer();
                let Poll::Ready(Ok(x)) = w.retain(&mut cx, 65536, make) else {
                    panic!("short blocked")
                };
                assert_eq!(x.len(), 8192);
                starts.push(x);
            }
            let mut extra = pool.writer();
            assert!(extra.retain(&mut cx, 8192, make).is_pending());
            drop(starts.pop());
            // A queued request must retain its FIFO position.
            assert!(extra.retain(&mut cx, 8192, make).is_pending());
            drop(starts);
            assert_eq!(tx.available_permits(), 0);
            drop(live);
            let Poll::Ready(Ok(x)) = waiting.retain(&mut cx, 4096, make) else {
                panic!("no release")
            };
            let Poll::Ready(Ok(y)) = extra.retain(&mut cx, 8192, make) else {
                panic!("no release")
            };
            drop((bulk, x, y));
            assert_eq!(tx.available_permits(), 32 * MIB);
        }

        #[tokio::test(start_paused = true)]
        async fn dormant_upload_releases_its_membership_without_restarting_input() {
            let pool = UploadGroup::default().0;
            let tx = pool.0.clone();
            let ctrl = pool.2.as_ref().unwrap();
            let mut guards: Vec<_> = (0..ENTER).map(|_| ctrl.join(&tx)).collect();
            let mut active = guards.pop();
            guards.truncate(LEAVE);
            assert!(guards[0].wide());
            let mut bytes = 0;
            let mut started = 0;
            let value = Active::read(&mut active, &mut bytes, async {
                started += 1;
                tokio::time::sleep(std::time::Duration::from_secs(2)).await;
                assert_eq!(tx.available_permits(), 32 * MIB);
                1234
            })
            .await;
            assert_eq!(started, 1);
            assert_eq!(value, 1234);
            assert_eq!(bytes, Active::WARMUP);
            assert!(active.is_none());
            assert!(!guards[0].wide());
        }

        #[tokio::test]
        async fn cancelling_the_pending_input_returns_parked_permits() {
            let pool = UploadGroup::default().0;
            let tx = pool.0.clone();
            let ctrl = pool.2.as_ref().unwrap();
            let mut guards: Vec<_> = (0..ENTER).map(|_| ctrl.join(&tx)).collect();
            let mut active = guards.pop();
            guards.truncate(LEAVE);
            let mut handle = Box::pin(async move {
                let mut n = 0;
                Active::read(&mut active, &mut n, std::future::pending::<()>()).await;
            });
            assert!(futures_util::poll!(&mut handle).is_pending());
            assert_eq!(tx.available_permits(), 8 * MIB);
            drop(handle);
            assert_eq!(tx.available_permits(), 32 * MIB);
        }

        #[cfg(feature = "server")]
        #[tokio::test]
        async fn listener_keeps_its_prefix_pool_separate_under_pressure() {
            let pool = Pool::listener(64 * MIB);
            let main = pool.0.clone();
            let reserve = pool.1.as_ref().unwrap();
            let group = pool.2.as_ref().unwrap();
            let live: Vec<_> = (0..ENTER).map(|_| group.join(&main)).collect();
            let target = 48 * MIB - group.parked_bytes();
            assert_eq!(main.available_permits(), target);
            assert!(group.start(32).is_none());
            let held = main.clone().try_acquire_many_owned(target as u32).unwrap();
            let mut big = pool.writer();
            big.first = 0;
            let mut new = pool.writer();
            let mut cx = Context::from_waker(Waker::noop());
            let make = |n| Bytes::from(vec![2; n]);
            assert!(big.retain(&mut cx, 8192, make).is_pending());
            assert_eq!(reserve.bytes.available_permits(), 16 * MIB);
            let Poll::Ready(Ok(x)) = new.retain(&mut cx, 4096, make) else {
                panic!("opening blocked")
            };
            drop((x, held, live, big, new));
            assert_eq!(main.available_permits(), 48 * MIB);
            assert_eq!(reserve.bytes.available_permits(), 16 * MIB);
        }

        #[tokio::test]
        async fn delayed_writer_wakes_fifo_and_cannot_repark_early() {
            let pool = UploadGroup::default().0;
            let tx = pool.0.clone();
            let ctrl = pool.2.as_ref().unwrap();
            let mut live: Vec<_> = (0..ENTER).map(|_| ctrl.join(&tx)).collect();
            assert_eq!(tx.available_permits(), 8 * MIB);
            let mut queued = std::pin::pin!(tx.clone().acquire_many_owned((10 * MIB) as u32));
            assert!(futures_util::poll!(&mut queued).is_pending());
            let other = ctrl.join_path(&tx, false);
            let grant = tokio::time::timeout(std::time::Duration::from_secs(2), queued)
                .await
                .unwrap()
                .unwrap();
            assert!(!live[1].wide());
            assert_eq!(tx.available_permits(), 22 * MIB);
            live[0].update(false);
            drop(grant);
            drop(other);
            assert!(!live[1].wide());
            assert_eq!(tx.available_permits(), 32 * MIB);
            live[0].update(true);
            assert!(live[1].wide());
            assert_eq!(tx.available_permits(), 8 * MIB);
            live[2].update(false);
            live[2].update(false);
            assert_eq!(tx.available_permits(), 32 * MIB);
            live.truncate(LEAVE);
            assert!(!live[0].wide());
            drop(live);
            assert_eq!(tx.available_permits(), 32 * MIB);
            assert_eq!(ctrl.state.lock().unwrap().distant, 0);
        }

        #[test]
        fn current_delay_can_veto_an_old_fast_minimum() {
            use std::time::Duration as D;
            let eligible = |a, b| Active::near((D::from_micros(a), D::from_micros(b)));
            assert!(!eligible(0, 0));
            assert!(eligible(6000, 24000));
            assert!(!eligible(6001, 6001));
            assert!(!eligible(100, 24001));
            assert!(!eligible(333000, 333000));
        }

        #[test]
        fn idle_and_small_groups_keep_all_the_credit() {
            let pool = UploadGroup::default().0;
            let tx = pool.0.clone();
            let ctrl = pool.2.as_ref().unwrap();
            let mut live: Vec<_> = (0..ENTER - 1).map(|_| ctrl.join(&tx)).collect();
            assert_eq!(tx.available_permits(), 32 * MIB);
            live.push(ctrl.join(&tx));
            assert_eq!(tx.available_permits(), 8 * MIB);
            live.truncate(LEAVE + 1);
            assert_eq!(tx.available_permits(), 8 * MIB);
            live.pop();
            assert_eq!(tx.available_permits(), 32 * MIB);
            drop(live);
            assert_eq!(tx.available_permits(), 32 * MIB);
            assert!(Pool::new(32 * MIB).2.is_none());
        }

        #[tokio::test]
        async fn outstanding_owners_do_not_overcommit_or_lose_the_fifo_wakeup() {
            let pool = UploadGroup::default().0;
            let tx = pool.0.clone();
            let ctrl = pool.2.as_ref().unwrap();
            let mut large = tx
                .clone()
                .try_acquire_many_owned((31 * MIB) as u32)
                .unwrap();
            let mut live: Vec<_> = (0..ENTER).map(|_| ctrl.join(&tx)).collect();
            assert_eq!(tx.available_permits(), 0);
            let mut first = std::pin::pin!(tx.clone().acquire_many_owned((9 * MIB) as u32));
            assert!(futures_util::poll!(&mut first).is_pending());
            ctrl.retire(&mut large);
            assert_eq!(large.num_permits(), 8 * MIB);
            drop(large);
            assert!(futures_util::poll!(&mut first).is_pending());
            live.truncate(LEAVE);
            let grant = tokio::time::timeout(std::time::Duration::from_secs(2), first)
                .await
                .unwrap()
                .unwrap();
            assert_eq!(tx.available_permits(), 23 * MIB);
            drop(grant);
            assert_eq!(tx.available_permits(), 32 * MIB);
        }

        #[test]
        fn sliced_retransmission_credits_outlive_the_writer_and_transition() {
            let pool = UploadGroup::default().0;
            let tx = pool.0.clone();
            let mut writer = pool.writer();
            let live = writer.begin_bulk().unwrap();
            let mut cx = Context::from_waker(Waker::noop());
            let Poll::Ready(Ok(block)) =
                writer.retain(&mut cx, 131072, |n| Bytes::from(vec![4; n]))
            else {
                panic!("expected credit")
            };
            let prefix = block.slice(..1);
            drop((writer, block));
            let others: Vec<_> = (1..ENTER)
                .map(|_| pool.2.as_ref().unwrap().join(&tx))
                .collect();
            assert_eq!(tx.available_permits(), 8 * MIB - 131072);
            drop((live, others));
            assert_eq!(tx.available_permits(), 32 * MIB - 131072);
            drop(prefix);
            assert_eq!(tx.available_permits(), 32 * MIB);
        }
    }
}

#[cfg(target_os = "linux")]
pub(crate) use elasticity::Active;

#[cfg(all(test, feature = "server", target_os = "linux"))]
mod admission_tests {
    use super::*;
    use std::{future::poll_fn, time::Duration};
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        time::timeout,
    };
    const BLOCK: usize = 512 * 1024;
    const MIB: usize = 1024 * 1024;

    fn start() -> (Pool, Writer, Vec<Active>) {
        let pool = Pool::listener(64 * MIB);
        let mut writer = pool.writer();
        writer.first = 0;
        writer.local_limit = BLOCK;
        let mut active = vec![writer.begin_bulk().unwrap()];
        for _ in 1..32 {
            active.push(pool.writer().begin_bulk().unwrap());
        }
        assert_eq!(pool.0.available_permits(), 8 * MIB);
        (pool, writer, active)
    }
    fn make(n: usize) -> Bytes {
        Bytes::from(vec![0x67; n])
    }
    fn take(w: &mut Writer, n: usize) -> Bytes {
        let mut cx = Context::from_waker(Waker::noop());
        let Poll::Ready(Ok(b)) = w.retain(&mut cx, n, make) else {
            panic!("grant expected")
        };
        b
    }
    fn full(w: &mut Writer) -> (Bytes, Bytes) {
        (take(w, BLOCK), take(w, BLOCK))
    }

    #[tokio::test]
    async fn last_slice_notifies_waiter_without_taking_a_shared_permit() {
        let (pool, mut w, _active) = start();
        let (a, b) = full(&mut w);
        let tail = a.slice(a.len() - 1..);
        drop(a);
        let (tx, rx) = tokio::sync::oneshot::channel();
        let job = tokio::spawn(async move {
            let mut first = std::pin::pin!(poll_fn(|cx| w.retain(cx, BLOCK, make)));
            assert!(futures_util::poll!(first.as_mut()).is_pending());
            tx.send(()).unwrap();
            first.await.unwrap()
        });
        rx.await.unwrap();
        let other = pool
            .0
            .clone()
            .try_acquire_many_owned((7 * MIB) as u32)
            .unwrap();
        assert_eq!(pool.0.available_permits(), 0);
        let mut short = pool.writer();
        let response = take(&mut short, 2048);
        assert_eq!(response.len(), 2048);
        assert_eq!(
            pool.1.as_ref().unwrap().bytes.available_permits(),
            16 * MIB - 2048
        );
        assert!(!job.is_finished());
        drop(tail);
        let next = timeout(Duration::from_secs(2), job).await.unwrap().unwrap();
        assert_eq!(next.len(), BLOCK);
        drop((next, b, other, response));
        assert_eq!(pool.0.available_permits(), 8 * MIB);
        assert_eq!(pool.1.as_ref().unwrap().bytes.available_permits(), 16 * MIB);
    }
    #[tokio::test]
    async fn leave_by_rtt_or_population_wakes_local_wait_without_an_ack() {
        for distant in [false, true] {
            let (pool, mut w, mut group) = start();
            let held = full(&mut w);
            let mut wait = std::pin::pin!(poll_fn(|cx| w.retain(cx, BLOCK, make)));
            assert!(futures_util::poll!(wait.as_mut()).is_pending());
            let change = async {
                tokio::task::yield_now().await;
                if distant {
                    let near = Active::near((Duration::from_millis(1), Duration::from_millis(25)));
                    assert!(!near);
                    group[1].update(near);
                } else {
                    group.truncate(24);
                }
            };
            let (grant, ()) = timeout(Duration::from_secs(2), async {
                tokio::join!(biased;wait.as_mut(),change)
            })
            .await
            .unwrap();
            assert!(!group[0].wide());
            assert_eq!(pool.0.available_permits(), 48 * MIB - 3 * BLOCK);
            drop((held, grant.unwrap()));
            assert_eq!(pool.0.available_permits(), 48 * MIB);
        }
    }
    #[tokio::test]
    async fn shrink_retry_and_cancel_do_not_take_a_fifo_position() {
        let (pool, mut w, _group) = start();
        let part = take(&mut w, 17);
        let block = take(&mut w, BLOCK);
        let mut cx = Context::from_waker(Waker::noop());
        assert!(w.retain(&mut cx, BLOCK, make).is_pending());
        assert_eq!(w.queued, None);
        let rest = take(&mut w, BLOCK - 17);
        assert_eq!(rest.len(), BLOCK - 17);
        assert!(w.retain(&mut cx, 1, make).is_pending());
        let account = Arc::downgrade(&w.gate.as_ref().unwrap().used);
        drop(w);
        assert_eq!(pool.0.available_permits(), 7 * MIB);
        let mut fresh = pool.writer();
        fresh.local_limit = 2 * MIB;
        fresh.first = 0;
        let _member = fresh.begin_bulk().unwrap();
        let over = take(&mut fresh, 3 * MIB);
        assert_eq!(over.len(), MIB);
        drop((part, block, rest, over));
        assert!(account.upgrade().is_none());
        assert_eq!(pool.0.available_permits(), 8 * MIB);
    }
    #[tokio::test]
    async fn preserve_an_older_global_wait_when_wide_reenters() {
        let (pool, mut w, mut group) = start();
        let held = full(&mut w);
        group[1].update(false);
        let all = pool
            .0
            .clone()
            .try_acquire_many_owned((47 * MIB) as u32)
            .unwrap();
        let r = pool.1.as_ref().unwrap();
        let spare = r
            .bytes
            .clone()
            .try_acquire_many_owned(r.capacity as u32)
            .unwrap();
        let mut cx = Context::from_waker(Waker::noop());
        assert!(w.retain(&mut cx, BLOCK, make).is_pending());
        assert_eq!(w.queued, Some(BLOCK as u32));
        group[1].update(true);
        assert!(group[0].wide());
        let mut next = pool.writer();
        next.first = 0;
        assert!(next.retain(&mut cx, 1, make).is_pending());
        let mut all = all;
        drop(all.split(BLOCK).unwrap());
        assert!(next.retain(&mut cx, 1, make).is_pending());
        let grandfathered = take(&mut w, BLOCK);
        assert!(w.retain(&mut cx, 1, make).is_pending());
        assert!(w.queued.is_none());
        drop((held, grandfathered, spare, all, next, w, group));
        assert_eq!(pool.0.available_permits(), 48 * MIB);
    }
    #[tokio::test]
    async fn pause_and_restart_keep_the_charge_until_the_last_slice() {
        let (pool, mut w, _group) = start();
        let held = full(&mut w);
        let mut cx = Context::from_waker(Waker::noop());
        assert!(w.retain(&mut cx, 1, make).is_pending());
        w.pause_admission();
        let small = take(&mut w, 123);
        let _again = w.begin_bulk().unwrap();
        assert!(w.retain(&mut cx, 1, make).is_pending());
        drop(held);
        let small2 = take(&mut w, 123);
        drop((small, small2));
        assert_eq!(pool.0.available_permits(), 8 * MIB);
    }
    #[tokio::test]
    async fn quinn_partial_and_complete_writes_return_every_owner() -> io::Result<()> {
        timeout(Duration::from_secs(8), async {
            let (_, config, server) = super::tests::loopback(MIB, (BLOCK + 12345) as u32)?;
            let client = config.connect().await?;
            let mut local = client.open_tcp_fast("127.0.0.1:8080").await?;
            let crate::Request::Tcp(req) = server.accept().await? else {
                panic!("expected TCP")
            };
            let mut peer = req.accept().await?;
            let (pool, w, _active) = start();
            // The client's send half targets the small advertised stream
            // window. Use the same listener writer as the server path.
            local.credit = Some(w);
            let body = Bytes::from(
                (0..4 * BLOCK + 13)
                    .map(|i| (i % 251) as u8)
                    .collect::<Vec<_>>(),
            );
            let mut rest = body.clone();
            {
                let mut cx = Context::from_waker(Waker::noop());
                assert!(matches!(
                    local.poll_write_chunk(&mut cx, &mut rest),
                    Poll::Ready(Ok(BLOCK))
                ));
                let Poll::Ready(Ok(n)) = local.poll_write_chunk(&mut cx, &mut rest) else {
                    panic!("partial write")
                };
                assert!((1..BLOCK).contains(&n));
                assert_eq!(rest, body.slice(BLOCK + n..));
                assert!(local.poll_write_chunk(&mut cx, &mut rest).is_pending());
                let w = local.credit.as_ref().unwrap();
                assert!(w.waiting_for_credit() && w.queued.is_none());
                assert_eq!(pool.0.available_permits(), 7 * MIB);
            }
            let mut got = Vec::new();
            tokio::try_join!(
                async {
                    while !rest.is_empty() {
                        assert_ne!(
                            poll_fn(|cx| local.poll_write_chunk(cx, &mut rest)).await?,
                            0
                        );
                    }
                    local.shutdown().await
                },
                peer.read_to_end(&mut got)
            )?;
            assert_eq!(got, body);
            assert_eq!(local.send.stopped().await.map_err(io::Error::other)?, None);
            assert_eq!(pool.0.available_permits(), 8 * MIB);
            Ok::<_, io::Error>(())
        })
        .await?
    }
    #[tokio::test]
    async fn peer_stop_interrupts_local_wait_and_reconnect_starts_empty() -> io::Result<()> {
        timeout(Duration::from_secs(8), async {
            let (_, config, server) = super::tests::loopback(MIB, crate::STREAM_RECEIVE_WINDOW)?;
            let (pool, mut w, _active) = start();
            let held = full(&mut w);
            let client = config.connect().await?;
            let mut local = client.open_tcp_fast("127.0.0.1:8080").await?;
            let crate::Request::Tcp(req) = server.accept().await? else {
                panic!("expected TCP")
            };
            let mut peer = req.accept().await?;
            poll_fn(|cx| local.recv.poll_confirm(cx)).await?;
            peer.credit = Some(w);
            let mut bytes = Bytes::from_static(b"must remain unchanged");
            {
                let mut write = std::pin::pin!(poll_fn(|cx| peer.poll_write_chunk(cx, &mut bytes)));
                assert!(futures_util::poll!(write.as_mut()).is_pending());
                local.recv.confirmed().stop(1u32.into()).unwrap();
                assert_eq!(
                    write.await.unwrap_err().kind(),
                    io::ErrorKind::ConnectionReset
                );
            }
            assert_eq!(bytes, &b"must remain unchanged"[..]);
            assert!(!peer.credit.as_ref().unwrap().waiting_for_credit());
            drop((peer, local, client));
            let new = config.connect().await?;
            let mut again = new.open_tcp_fast("127.0.0.1:8080").await?;
            let crate::Request::Tcp(req) = server.accept().await? else {
                panic!("expected TCP")
            };
            let mut fresh = req.accept().await?;
            fresh.credit = Some(pool.writer());
            fresh.write_all(b"fresh").await?;
            let mut got = [0; 5];
            again.read_exact(&mut got).await?;
            assert_eq!(&got, b"fresh");
            drop(held);
            Ok::<_, io::Error>(())
        })
        .await?
    }
}
