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

#[cfg(all(target_os = "linux", feature = "network-upload"))]
impl UploadGroup {
    #[cfg(all(test, feature = "server"))]
    pub(crate) fn payload_budget(&self) -> Arc<Semaphore> {
        self.0.0.clone()
    }

    /// Build a separate dispatch budget for a configuration in which
    /// every eligible producer is a network, non-loopback TCP source.
    #[doc(hidden)]
    pub fn network_sources(routes: usize) -> Self {
        let group = Self::default();
        if routes < crate::network::ENTER {
            return group;
        }
        group
            .0
            .2
            .as_ref()
            .expect("client group")
            .network
            .get_or_init(|| Arc::new(crate::network::Group::with_routes(routes)));
        group
    }

    pub(crate) fn new_route(&self) -> Option<usize> {
        self.0.2.as_ref()?.network.get().map(|g| g.route())
    }
}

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
}

#[cfg(target_os = "linux")]
impl Drop for Retained {
    fn drop(&mut self) {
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

#[cfg(target_os = "linux")]
pub(crate) const POOLED_READ: usize = 256 * 1024;

impl Writer {
    #[cfg(target_os = "linux")]
    pub(crate) fn reply_meter(&self) -> Option<elasticity::ReplyMeter> {
        if self.local_limit != POOLED_READ {
            return None;
        }
        self.group.clone().map(elasticity::ReplyMeter::new)
    }
    #[cfg(target_os = "linux")]
    pub(crate) fn may_join(&self) -> bool {
        self.local_limit != POOLED_READ || self.group.as_ref().is_none_or(|g| g.replies_ready())
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn begin_path(
        &mut self,
        near: bool,
        lane: Option<Arc<UploadLane>>,
    ) -> Option<Active> {
        let group = self.group.as_ref()?;
        self.bulk = true;
        Some(group.register(&self.permits.clone_inner(), near, lane))
    }
    #[cfg(all(target_os = "linux", test))]
    pub(crate) fn begin_bulk(&mut self) -> Option<Active> {
        self.begin_path(true, None)
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn bulk_hint(&self) -> impl Fn() -> bool + Send + Sync + Unpin + use<> {
        let group = self.group.clone();
        move || group.as_ref().is_some_and(|g| g.engaged())
    }

    pub(crate) fn waiting_for_credit(&self) -> bool {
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
        self.retain_request(cx, len.min(self.local_limit), make)
    }

    fn retain_request(
        &mut self,
        cx: &mut Context<'_>,
        len: usize,
        make: impl FnOnce(usize) -> Bytes,
    ) -> Poll<io::Result<Bytes>> {
        // Never race two queued acquisitions. Once in the FIFO, wait for
        // that grant even if a separate reservation becomes available.
        // A newly opened short stream need not join the common FIFO
        // while permits are parked. Never bypass a queued acquisition.
        #[cfg(target_os = "linux")]
        if self.first > 56 * 1024
            && self.queued.is_none()
            && self.permits.available_permits() < len
            && let Some(group) = &self.group
            && let Some(mut prefix) = group.start(len.min(self.first - 56 * 1024))
        {
            prefix.bytes = make(prefix.permit.num_permits());
            return Poll::Ready(Ok(Bytes::from_owner(prefix)));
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
            _permit: permit,
        })))
    }

    #[cfg(target_os = "linux")]
    pub(crate) const REPLY_LIMIT: usize = 1024;

    #[cfg(target_os = "linux")]
    fn opening_left(&self) -> usize {
        if self.reserve.is_some() {
            self.first
        } else {
            self.first.saturating_sub(56 * 1024)
        }
    }

    // One TCP read can straddle the last few bytes of opening credit.
    // Qualify only the exact suffix, once, and never its later fragments.
    #[cfg(target_os = "linux")]
    pub(crate) fn reply_suffix(&self, len: usize) -> usize {
        len.saturating_sub(self.opening_left())
    }

    #[cfg(target_os = "linux")]
    fn reply_loan(&self, len: usize) -> Option<elasticity::ParkedLoan> {
        // Keep startup credit and FIFO ownership unchanged. A return
        // message can only use spare parked permits, never an older
        // writer's place or the listener's opening reserve.
        if len == 0
            || len > Self::REPLY_LIMIT
            || self.queued.is_some()
            || self.opening_left() != 0
            || self.permits.available_permits() >= len
        {
            return None;
        }
        let group = self.group.as_ref()?;
        if !group.engaged() {
            return None;
        }
        group.reply(len)
    }

    // A wait for shared credit has no pending Quinn write. Listen for
    // STOP_SENDING or connection loss while unrelated streams hold the pool.
    // Allocate the notification only on actual contention.
    fn retain_for_send(
        &mut self,
        cx: &mut Context<'_>,
        send: &SendStream,
        len: usize,
        _in_reply: bool,
        make: impl FnOnce(usize) -> Bytes,
    ) -> Poll<io::Result<Bytes>> {
        #[cfg(target_os = "linux")]
        if _in_reply && let Some(mut loan) = self.reply_loan(len) {
            loan.bytes = make(len);
            return Poll::Ready(Ok(Bytes::from_owner(loan)));
        }
        let result = self.retain(cx, len, make);
        self.wait_for_grant(cx, send, result)
    }

    fn wait_for_grant(
        &mut self,
        cx: &mut Context<'_>,
        send: &SendStream,
        result: Poll<io::Result<Bytes>>,
    ) -> Poll<io::Result<Bytes>> {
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
        let bytes =
            ready!(
                self.retain_for_send(cx, send, buf.len(), false, |n| Bytes::copy_from_slice(
                    &buf[..n]
                ))
            )?;
        let n = ready!(send.poll_write_chunks(cx, &mut [bytes]))?.bytes;
        self.first = self.first.saturating_sub(n);
        Poll::Ready(Ok(n))
    }
}

// A visible suffix can keep a much larger allocation alive after earlier
// ranges have been acknowledged. Test the original capacity on every grant.
fn retain_prefix(chunk: &Bytes, allocation: usize, n: usize) -> Bytes {
    if allocation.max(chunk.len()) > n * 2 {
        Bytes::copy_from_slice(&chunk[..n])
    } else {
        chunk.slice(..n)
    }
}

#[cfg(all(target_os = "linux", feature = "network-upload"))]
impl Writer {
    pub(super) fn dispatch_group(&self) -> Option<Arc<crate::network::Group>> {
        if self.local_limit != 128 * 1024 || self.reserve.is_some() {
            return None;
        }
        self.group.as_ref()?.network.get().cloned()
    }

    // A network producer has completed its opening writes and holds an
    // independent admission charge. Preserve the ordinary FIFO waiter and
    // retain the actual payload through the last ACK or reset as usual.
    pub(super) fn poll_dispatch(
        &mut self,
        cx: &mut Context<'_>,
        send: &mut SendStream,
        chunk: &mut Bytes,
        allocation: usize,
        credit: &mut Option<quinn_proto::FirstSendCredit>,
    ) -> Poll<io::Result<usize>> {
        debug_assert!(self.first == 0 && !self.bulk && self.reserve.is_none());
        debug_assert!(chunk.len() <= crate::network::BLOCK && credit.is_some());
        let grant = self.retain_request(cx, chunk.len(), |n| retain_prefix(chunk, allocation, n));
        let data = ready!(self.wait_for_grant(cx, send, grant))?;
        let n = ready!(send.poll_write_with_credit(cx, &mut [data], credit))?.bytes;
        chunk.advance(n);
        Poll::Ready(Ok(n))
    }
}

pub(crate) fn poll_chunk(
    cx: &mut Context<'_>,
    send: &mut SendStream,
    credit: &mut Option<Writer>,
    chunk: &mut Bytes,
    allocation: usize,
) -> Poll<io::Result<usize>> {
    poll_offer(cx, send, credit, chunk, allocation, false, Some)
        .map(|r| r.map(|n| n.expect("unconditional offer")))
}

// None means an upstream budget declined the newly issued grant.
// The original input remains untouched and no common credit is retained.
pub(crate) fn poll_offer(
    cx: &mut Context<'_>,
    send: &mut SendStream,
    credit: &mut Option<Writer>,
    chunk: &mut Bytes,
    allocation: usize,
    in_reply: bool,
    claim: impl FnOnce(Bytes) -> Option<Bytes>,
) -> Poll<io::Result<Option<usize>>> {
    let n = if let Some(writer) = credit {
        let bytes = ready!(
            writer.retain_for_send(cx, send, chunk.len(), in_reply, |n| retain_prefix(
                chunk, allocation, n
            ))
        )?;
        let Some(bytes) = claim(bytes) else {
            // The common permit has already been returned by the refused owner.
            return Poll::Ready(Ok(None));
        };
        // A pending/failed write drops the reservation and leaves the caller's
        // bytes alone. A partial write retains the backing block until ACK.
        let n = ready!(send.poll_write_chunks(cx, &mut [bytes]))?.bytes;
        writer.first = writer.first.saturating_sub(n);
        chunk.advance(n);
        n
    } else {
        ready!(send.poll_write_chunks(cx, std::slice::from_mut(chunk)))?.bytes
    };
    Poll::Ready(Ok(Some(n)))
}

#[cfg(test)]
pub(crate) mod tests {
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
    pub(crate) fn loopback(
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
    async fn a_small_one_way_read_still_has_to_join_the_ordinary_queue() -> io::Result<()> {
        const MIB: usize = 1024 * 1024;
        let (_, config, server) = loopback(32 * MIB, crate::STREAM_RECEIVE_WINDOW)?;
        let client = config.connect().await?;
        let mut local = client.open_tcp_fast("127.0.0.1:8080").await?;
        let crate::Request::Tcp(req) = server.accept().await? else {
            panic!("expected TCP");
        };
        let mut stream = req.accept().await?;
        poll_fn(|cx| local.recv.poll_confirm(cx)).await?;
        let pool = Pool::listener(64 * MIB);
        let _live: Vec<_> = (0..32)
            .map(|_| pool.writer().begin_bulk().unwrap())
            .collect();
        let mut writer = pool.writer();
        writer.first = 0;
        stream.credit = Some(writer);
        let mut held = pool
            .0
            .clone()
            .try_acquire_many_owned((8 * MIB) as u32)
            .unwrap();
        // The entire read is short, but no reverse data has reached the TCP side.
        let mut input = b"five!" as &[u8];
        {
            let mut work = std::pin::pin!(stream.relay_tcp(
                &mut input,
                tokio::io::sink(),
                |_| panic!("one-way reply bypassed the queue"),
                |_| panic!("unexpected reverse data")
            ));
            assert!(futures_util::poll!(&mut work).is_pending());
        }
        assert!(input.is_empty());
        assert!(stream.credit.as_ref().unwrap().waiting_for_credit());
        let mut later = std::pin::pin!(pool.0.clone().acquire_owned());
        assert!(futures_util::poll!(&mut later).is_pending());
        drop(held.split(1).unwrap());
        assert!(futures_util::poll!(&mut later).is_pending());
        drop(stream);
        drop(
            tokio::time::timeout(std::time::Duration::from_secs(1), later)
                .await?
                .unwrap(),
        );
        drop(held);
        assert_eq!(pool.0.available_permits(), 8 * MIB);
        Ok(())
    }

    #[cfg(all(feature = "server", target_os = "linux"))]
    async fn crosses_startup_boundary(server_writes: bool, len: usize) -> io::Result<()> {
        use std::time::Duration;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        const MIB: usize = 1024 * 1024;
        tokio::time::timeout(Duration::from_secs(8), async {
            let (_, config, server) = loopback(32 * MIB, crate::STREAM_RECEIVE_WINDOW)?;
            let client = config.connect().await?;
            let mut local = client.open_tcp_fast("127.0.0.1:8080").await?;
            let crate::Request::Tcp(req) = server.accept().await? else {
                panic!("expected TCP")
            };
            let remote = req.accept().await?;
            poll_fn(|cx| local.recv.poll_confirm(cx)).await?;
            let (mut stream, mut peer, pool) = if server_writes {
                (remote, local, Pool::listener(64 * MIB))
            } else {
                (local, remote, UploadGroup::default().0)
            };
            let mut writer = pool.writer();
            // The first byte is still covered by the opening allowance.
            // Neither half can obtain any ordinary FIFO credit here.
            writer.first = if server_writes { 1 } else { 56 * 1024 + 1 };
            stream.credit = Some(writer);
            let total = pool.0.available_permits();
            let guards: Vec<_> = (0..32)
                .map(|_| pool.writer().begin_bulk().unwrap())
                .collect();
            let held = pool
                .0
                .clone()
                .try_acquire_many_owned((8 * MIB) as u32)
                .unwrap();
            let mut oldest = std::pin::pin!(pool.0.clone().acquire_many_owned((8 * MIB) as u32));
            assert!(futures_util::poll!(&mut oldest).is_pending());
            // The in-memory socket makes the read boundary deterministic.
            // One write fits in the pipe. It corresponds to one actual
            // relay read, independent of HTTP message or record boundaries.
            let (mut app, pipe) = tokio::io::duplex(2048);
            let (read, write) = tokio::io::split(pipe);
            let relay = stream.relay_tcp(read, write, |_| {}, |_| {});
            let observe = async {
                peer.write_all(b"query").await?;
                let mut query = [0; 5];
                app.read_exact(&mut query).await?;
                assert_eq!(&query, b"query");
                let body: Vec<_> = (0..len).map(|i| i as u8).collect();
                assert_eq!(app.write(&body).await?, len);
                let mut first = [0];
                peer.read_exact(&mut first).await?;
                assert_eq!(first[0], body[0]);
                let mut rest = vec![0; len - 1];
                assert!(futures_util::poll!(&mut oldest).is_pending());
                if len > Writer::REPLY_LIMIT {
                    // A long read is not a short reply even if its suffix
                    // would fit. The earlier waiter receives the entire pool.
                    drop(held);
                    let grant = oldest.await.unwrap();
                    assert!(futures_util::poll!(Box::pin(peer.read_exact(&mut rest))).is_pending());
                    drop(grant);
                } else {
                    tokio::time::timeout(Duration::from_secs(1), peer.read_exact(&mut rest))
                        .await
                        .expect("reply suffix stranded at startup boundary")?;
                    assert!(futures_util::poll!(&mut oldest).is_pending());
                    peer.write_all(b"again").await?;
                    app.read_exact(&mut query).await?;
                    assert_eq!(&query, b"again");
                    app.write_all(b"next").await?;
                    let mut next = [0; 4];
                    peer.read_exact(&mut next).await?;
                    assert_eq!(&next, b"next");
                    assert!(futures_util::poll!(&mut oldest).is_pending());
                    drop(held);
                    drop(oldest.await.unwrap());
                }
                if len > Writer::REPLY_LIMIT {
                    peer.read_exact(&mut rest).await?;
                }
                assert_eq!(rest, body[1..]);
                app.shutdown().await?;
                assert_eq!(peer.read(&mut [0]).await?, 0);
                peer.shutdown().await?;
                assert_eq!(app.read(&mut [0]).await?, 0);
                Ok::<_, io::Error>(())
            };
            tokio::try_join!(relay, observe)?;
            drop(guards);
            drop(
                pool.0
                    .clone()
                    .acquire_many_owned(total as u32)
                    .await
                    .unwrap(),
            );
            assert_eq!(pool.0.available_permits(), total);
            Ok::<_, io::Error>(())
        })
        .await?
    }

    #[cfg(all(feature = "server", target_os = "linux"))]
    #[tokio::test]
    async fn reply_crosses_listener_startup_boundary() -> io::Result<()> {
        for n in [8, 1023, 1024, 1025] {
            crosses_startup_boundary(true, n).await?;
        }
        Ok(())
    }

    #[cfg(all(feature = "server", target_os = "linux"))]
    #[tokio::test]
    async fn reply_crosses_client_startup_boundary() -> io::Result<()> {
        for n in [8, 1023, 1024, 1025] {
            crosses_startup_boundary(false, n).await?;
        }
        Ok(())
    }

    #[cfg(all(feature = "server", target_os = "linux"))]
    async fn established_exchange(server_writes: bool) -> io::Result<()> {
        use std::time::Duration;
        use tokio::{
            io::{AsyncReadExt, AsyncWriteExt},
            net::{TcpListener, TcpStream},
        };
        const MIB: usize = 1024 * 1024;
        tokio::time::timeout(Duration::from_secs(8), async {
            let (_, config, server) = loopback(32 * MIB, crate::STREAM_RECEIVE_WINDOW)?;
            let client = config.connect().await?;
            let mut local = client.open_tcp_fast("127.0.0.1:8080").await?;
            let crate::Request::Tcp(req) = server.accept().await? else {
                panic!("expected TCP")
            };
            let remote = req.accept().await?;
            poll_fn(|cx| local.recv.poll_confirm(cx)).await?;
            let (mut stream, mut peer, pool) = if server_writes {
                (remote, local, Pool::listener(64 * MIB))
            } else {
                (local, remote, UploadGroup::default().0)
            };
            stream.credit = Some(pool.writer());
            let total = pool.0.available_permits();
            let writers: Vec<_> = (0..32)
                .map(|_| pool.writer().begin_bulk().unwrap())
                .collect();
            let listener = TcpListener::bind("127.0.0.1:0").await?;
            let (mut app, (mut tcp, _)) = tokio::try_join!(
                TcpStream::connect(listener.local_addr()?),
                listener.accept()
            )?;
            let (input, output) = tcp.split();
            let relay = stream.relay_tcp(input, output, |_| {}, |_| {});
            let observe = async {
                // Use up both the client and listener startup allowances.
                let data = vec![7; 96 * 1024];
                let mut got = vec![0; data.len()];
                app.write_all(&data).await?;
                peer.read_exact(&mut got).await?;
                assert_eq!(got, data);
                let held = pool
                    .0
                    .clone()
                    .acquire_many_owned((8 * MIB) as u32)
                    .await
                    .unwrap();
                let mut oldest = std::pin::pin!(pool.0.clone().acquire_owned());
                assert!(futures_util::poll!(&mut oldest).is_pending());
                // Both turns must work on this same established TCP stream.
                for reply in [b"one", b"two"] {
                    peer.write_all(b"query").await?;
                    let mut request = [0; 5];
                    app.read_exact(&mut request).await?;
                    assert_eq!(&request, b"query");
                    app.write_all(reply).await?;
                    let mut buf = [0; 3];
                    tokio::time::timeout(Duration::from_secs(1), peer.read_exact(&mut buf))
                        .await
                        .expect("established small reply stuck behind unrelated bulk grants")?;
                    assert_eq!(&buf, reply);
                    assert!(futures_util::poll!(&mut oldest).is_pending());
                }
                app.shutdown().await?;
                assert_eq!(peer.read(&mut [0]).await?, 0);
                peer.shutdown().await?;
                assert_eq!(app.read(&mut [0]).await?, 0);
                drop(held);
                drop(oldest.await.unwrap());
                Ok::<_, io::Error>(())
            };
            tokio::try_join!(relay, observe)?;
            drop(writers);
            // The final ACK may arrive after FIN.
            drop(
                pool.0
                    .clone()
                    .acquire_many_owned(total as u32)
                    .await
                    .unwrap(),
            );
            assert_eq!(pool.0.available_permits(), total);
            Ok::<_, io::Error>(())
        })
        .await?
    }

    #[cfg(all(feature = "server", target_os = "linux"))]
    #[tokio::test]
    async fn established_listener_reply_can_use_parked_credit() -> io::Result<()> {
        established_exchange(true).await
    }

    #[cfg(all(feature = "server", target_os = "linux"))]
    #[tokio::test]
    async fn established_client_reply_can_use_parked_credit() -> io::Result<()> {
        established_exchange(false).await
    }

    #[cfg(all(feature = "server", target_os = "linux"))]
    #[tokio::test]
    async fn relay_observes_tcp_fin_after_bulk_without_waiting_for_more_credit() -> io::Result<()> {
        use crate::Request;
        use std::time::Duration;
        use tokio::{
            io::{AsyncReadExt, AsyncWriteExt},
            net::{TcpListener, TcpStream},
        };

        tokio::time::timeout(Duration::from_secs(10), async {
            const MIB: usize = 1024 * 1024;
            let (_, config, server) = loopback(32 * MIB, crate::STREAM_RECEIVE_WINDOW)?;
            let upload = UploadGroup::default();
            let pool = upload.0.clone();
            let client = config.with_upload_group(upload).connect().await?;
            let mut stream = client.open_tcp_fast("127.0.0.1:8080").await?;
            let Request::Tcp(req) = server.accept().await? else {
                panic!("expected TCP");
            };
            let mut peer = req.accept().await?;
            let listener = TcpListener::bind("127.0.0.1:0").await?;
            let (mut app, (mut tcp, _)) = tokio::try_join!(
                TcpStream::connect(listener.local_addr()?),
                listener.accept()
            )?;
            let (input, output) = tcp.split();
            let busy = stream.local_tcp_batches(true);
            let group = pool.2.as_ref().unwrap();
            let others: Vec<_> = (0..32).map(|_| group.join(&pool.0)).collect();
            assert!(busy());
            let relay = stream.relay_tcp(input, output, |_| {}, |_| {});
            let observe = async {
                let data = vec![0x73; Active::WARMUP + 17];
                let mut got = vec![0; data.len()];
                app.write_all(&data).await?;
                peer.read_exact(&mut got).await?;
                assert_eq!(data, got);
                // Wait for acknowledgement of the last data block. Hold
                // all credit and queue another stream ahead of any new read.
                // Do not assume a particular measured loopback RTT. A slow
                // path can release parked credit after crossing WARMUP.
                let budget = if busy() { 8 * MIB } else { 32 * MIB };
                let held = pool
                    .0
                    .clone()
                    .acquire_many_owned(budget as u32)
                    .await
                    .unwrap();
                let mut behind = std::pin::pin!(pool.0.clone().acquire_owned());
                assert!(futures_util::poll!(&mut behind).is_pending());
                app.shutdown().await?;
                assert_eq!(peer.read(&mut [0]).await?, 0);
                peer.write_all(b"reply").await?;
                peer.shutdown().await?;
                let mut answer = Vec::new();
                app.read_to_end(&mut answer).await?;
                assert_eq!(answer, b"reply");
                assert!(futures_util::poll!(&mut behind).is_pending());
                drop(held);
                drop(behind.await.unwrap());
                Ok::<_, io::Error>(())
            };
            tokio::try_join!(relay, observe)?;
            drop(others);
            assert_eq!(pool.0.available_permits(), 32 * MIB);
            Ok::<_, io::Error>(())
        })
        .await?
    }

    #[cfg(all(feature = "server", target_os = "linux"))]
    #[tokio::test]
    async fn pooled_upload_joins_its_own_group_and_keeps_the_server_limit() -> io::Result<()> {
        let (_, config, server) = loopback(512, crate::STREAM_RECEIVE_WINDOW)?;
        let shared = UploadGroup::default();
        let other = UploadGroup::default();
        let client = config.with_upload_group(shared.clone()).connect().await?;
        let mut stream = client.open_tcp_fast("127.0.0.1:8080").await?;
        let crate::Request::Tcp(req) = server.accept().await? else {
            panic!("expected TCP");
        };
        let mut peer = req.accept().await?;
        let ignored = peer.tcp_source_batches(false, true);
        assert!(!ignored());
        assert_eq!(peer.credit.as_ref().unwrap().local_limit, 128 * 1024);
        let tune_socket = stream.tcp_source_batches(false, true);
        let writer = stream.credit.as_mut().unwrap();
        assert_eq!(writer.local_limit, 256 * 1024);
        let a = UploadLane::new();
        let b = UploadLane::new();
        let active = writer.begin_path(true, Some(a.clone())).unwrap();
        let _unrelated: Vec<_> = (0..32)
            .map(|_| other.0.writer().begin_path(true, None).unwrap())
            .collect();
        let mut live: Vec<_> = (1..31)
            .map(|i| {
                shared
                    .0
                    .writer()
                    .begin_path(true, Some(if i < 16 { a.clone() } else { b.clone() }))
                    .unwrap()
            })
            .collect();
        assert!(!active.wide());
        live.push(shared.0.writer().begin_path(true, Some(b)).unwrap());
        assert!(active.wide());
        assert!(tune_socket());
        assert_eq!(shared.0.0.available_permits(), 8 * 1024 * 1024);
        live.last_mut().unwrap().update(false);
        assert!(!active.wide());
        assert!(!tune_socket());
        assert_eq!(shared.0.0.available_permits(), 32 * 1024 * 1024);
        drop((stream, peer));
        Ok(())
    }

    #[cfg(all(feature = "server", target_os = "linux"))]
    #[tokio::test]
    async fn compacted_suffix_keeps_its_lane_permit_after_waiting() -> io::Result<()> {
        use tokio::io::AsyncReadExt;
        const MIB: usize = 1024 * 1024;
        const ALLOCATION: usize = 64 * 1024;
        const TAIL: usize = 7;
        tokio::time::timeout(std::time::Duration::from_secs(8), async {
            let (_, config, server) = loopback(32 * MIB, crate::STREAM_RECEIVE_WINDOW)?;
            let client = config.connect().await?;
            let mut out = client.open_tcp_fast("127.0.0.1:8080").await?;
            let crate::Request::Tcp(req) = server.accept().await? else {
                panic!("expected TCP")
            };
            let mut reader = req.accept().await?;
            poll_fn(|cx| out.recv.poll_confirm(cx)).await?;
            let pool = UploadGroup::default().0;
            let a = UploadLane::with_capacity(ALLOCATION);
            let b = UploadLane::with_capacity(ALLOCATION);
            let active: Vec<_> = (0..32)
                .map(|i| {
                    pool.writer()
                        .begin_path(true, Some(if i < 16 { a.clone() } else { b.clone() }))
                        .unwrap()
                })
                .collect();
            let mut w = pool.writer();
            w.first = 0;
            w.bulk = true;
            let mut budget = Some(w);
            let charge = || active[1].claim(Bytes::from(vec![2; ALLOCATION]), None);
            let held = charge().unwrap();
            let mut part = Bytes::from(vec![0x4a; ALLOCATION]).slice(ALLOCATION - TAIL..);
            let mut cx = Context::from_waker(Waker::noop());
            assert!(matches!(
                poll_offer(
                    &mut cx,
                    &mut out.send,
                    &mut budget,
                    &mut part,
                    ALLOCATION,
                    false,
                    |d| active[0].claim(d, None)
                ),
                Poll::Ready(Ok(None))
            ));
            assert_eq!(pool.0.available_permits(), 8 * MIB);
            drop(held);
            // The retry must charge the compact copy actually handed to
            // Quinn. The original TCP allocation is dropped immediately.
            let mut ticket = active[0].reserve_lane(&out.send, part.len()).await?;
            assert!(ticket.is_some());
            // If ordinary credit is not ready yet, the lane remains
            // reserved. Cancelling here must return just that reservation.
            let occupied = pool
                .0
                .clone()
                .try_acquire_many_owned((8 * MIB) as u32)
                .unwrap();
            assert!(
                poll_offer(
                    &mut cx,
                    &mut out.send,
                    &mut budget,
                    &mut part,
                    ALLOCATION,
                    false,
                    |d| active[0].claim(d, ticket.take())
                )
                .is_pending()
            );
            assert!(ticket.is_some());
            assert!(charge().is_none());
            drop(ticket.take());
            assert!(charge().is_some());
            ticket = active[0].reserve_lane(&out.send, part.len()).await?;
            drop(occupied);
            assert!(matches!(
                poll_offer(
                    &mut cx,
                    &mut out.send,
                    &mut budget,
                    &mut part,
                    ALLOCATION,
                    false,
                    |d| active[0].claim(d, ticket.take())
                ),
                Poll::Ready(Ok(Some(TAIL)))
            ));
            assert!(ticket.is_none());
            drop(part);
            // No yield to the QUIC driver between the write and this test.
            assert_eq!(pool.0.available_permits(), 8 * MIB - TAIL);
            assert!(
                charge().is_none(),
                "compacted QUIC suffix lost lane credit before ACK"
            );
            let mut received = [0; TAIL];
            reader.read_exact(&mut received).await?;
            assert_eq!(received, [0x4a; TAIL]);
            drop(
                pool.0
                    .clone()
                    .acquire_many_owned((8 * MIB) as u32)
                    .await
                    .unwrap(),
            );
            assert!(charge().is_some());
            drop(active);
            assert_eq!(pool.0.available_permits(), 32 * MIB);
            Ok::<_, io::Error>(())
        })
        .await?
    }

    #[cfg(all(feature = "server", target_os = "linux"))]
    #[tokio::test]
    async fn upload_wait_does_not_monopolize_a_global_grant() -> io::Result<()> {
        use std::{task::Waker, time::Duration};
        use tokio::io::AsyncReadExt;
        const MIB: usize = 1024 * 1024;
        const BODY: usize = 64 * 1024;
        tokio::time::timeout(Duration::from_secs(8), async {
            let (_, config, server) = loopback(32 * MIB, crate::STREAM_RECEIVE_WINDOW)?;
            let client = config.connect().await?;
            let mut reader = client.open_tcp_fast("127.0.0.1:8080").await?;
            let crate::Request::Tcp(req) = server.accept().await? else {
                panic!("tcp")
            };
            let stream = req.accept().await?;
            poll_fn(|cx| reader.recv.poll_confirm(cx)).await?;
            let (mut stream, mut reader) = (reader, stream);
            let pool = UploadGroup::default().0;
            let same = UploadLane::with_capacity(2 * BODY);
            let other = UploadLane::with_capacity(2 * BODY);
            let guards: Vec<_> = (0..32)
                .map(|i| {
                    let mut w = pool.writer();
                    w.begin_path(
                        true,
                        Some(if i < 16 { same.clone() } else { other.clone() }),
                    )
                    .unwrap()
                })
                .collect();
            let held = pool
                .0
                .clone()
                .try_acquire_many_owned((8 * MIB) as u32)
                .unwrap();
            let mut credit = pool.writer();
            credit.first = 0;
            credit.bulk = true;
            let mut budget = Some(credit);
            let mut input = Bytes::from(vec![0x5c; BODY]);
            let call = |cx: &mut Context<'_>,
                        out: &mut SendStream,
                        b: &mut Option<Writer>,
                        v: &mut Bytes| {
                poll_offer(cx, out, b, v, BODY, false, |d| guards[0].claim(d, None))
            };
            let mut cx = Context::from_waker(Waker::noop());
            assert!(call(&mut cx, &mut stream.send, &mut budget, &mut input).is_pending());
            // With the ordinary permit missing the whole peer allowance must be free.
            let charged = guards[0]
                .claim(Bytes::from(vec![1; 2 * BODY]), None)
                .unwrap();
            let last = charged.slice(..1);
            drop(charged);
            drop(held);
            assert!(matches!(
                call(&mut cx, &mut stream.send, &mut budget, &mut input),
                Poll::Ready(Ok(None))
            ));
            assert_eq!(input.len(), BODY);
            assert_eq!(pool.0.available_permits(), 8 * MIB);
            {
                let mut wait = std::pin::pin!(guards[0].reserve_lane(&stream.send, input.len()));
                assert!(futures_util::poll!(&mut wait).is_pending());
                let next = pool
                    .0
                    .clone()
                    .try_acquire_many_owned((8 * MIB) as u32)
                    .unwrap();
                assert!(
                    guards[16]
                        .claim(Bytes::from(vec![3; 2 * BODY]), None)
                        .is_some()
                );
                drop(next);
            }
            drop(last);
            let n = poll_fn(|cx| call(cx, &mut stream.send, &mut budget, &mut input))
                .await?
                .unwrap();
            assert_eq!(n, BODY);
            let mut got = vec![0; BODY];
            reader.read_exact(&mut got).await?;
            assert!(got.iter().all(|n| *n == 0x5c));
            let grant = pool
                .0
                .clone()
                .acquire_many_owned((8 * MIB) as u32)
                .await
                .unwrap();
            drop(grant);
            drop(guards);
            assert_eq!(pool.0.available_permits(), 32 * MIB);
            Ok::<_, io::Error>(())
        })
        .await?
    }

    #[cfg(all(feature = "server", target_os = "linux"))]
    #[tokio::test]
    async fn a_blocked_upload_lane_observes_stop_without_a_global_permit() -> io::Result<()> {
        use std::time::Duration;
        const MIB: usize = 1024 * 1024;
        let (_, config, server) = loopback(512, crate::STREAM_RECEIVE_WINDOW)?;
        let client = config.connect().await?;
        let mut reader = client.open_tcp_fast("127.0.0.1:8080").await?;
        let crate::Request::Tcp(req) = server.accept().await? else {
            panic!("tcp")
        };
        let writer = req.accept().await?;
        poll_fn(|cx| reader.recv.poll_confirm(cx)).await?;
        let (mut reader, writer) = (writer, reader);
        let pool = UploadGroup::default().0;
        let same = UploadLane::with_capacity(4 * MIB);
        let other = UploadLane::with_capacity(4 * MIB);
        let guards: Vec<_> = (0..32)
            .map(|i| {
                let mut w = pool.writer();
                w.begin_path(
                    true,
                    Some(if i < 16 { same.clone() } else { other.clone() }),
                )
                .unwrap()
            })
            .collect();
        let data = guards[0].reserve_lane(&writer.send, 4 * MIB).await?;
        let mut task = std::pin::pin!(guards[1].reserve_lane(&writer.send, 128));
        assert!(futures_util::poll!(&mut task).is_pending());
        assert_eq!(pool.0.available_permits(), 8 * MIB);
        reader.recv.confirmed().stop(7u32.into()).unwrap();
        let error = tokio::time::timeout(Duration::from_secs(2), task)
            .await?
            .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::ConnectionReset);
        drop(data);
        assert_eq!(pool.0.available_permits(), 8 * MIB);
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
    async fn a_tiny_public_slice_does_not_pin_an_unrelated_large_owner() -> io::Result<()> {
        use crate::Request;
        use tokio::io::AsyncReadExt;
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            let (pool, config, server) = loopback(512, crate::STREAM_RECEIVE_WINDOW)?;
            let client = config.connect().await?;
            let mut writer = client.open_tcp_fast("127.0.0.1:8080").await?;
            let Request::Tcp(req) = server.accept().await? else {
                panic!("expected TCP");
            };
            let mut peer = req.accept().await?;
            let owner: Arc<[u8]> = vec![73; 2 * 1024 * 1024].into();
            let witness = Arc::downgrade(&owner);
            let block = Bytes::from_owner(owner);
            let mut tail = block.slice(block.len() - 41..);
            drop(block);
            {
                // No connection driver can run until the next await.
                let mut cx = Context::from_waker(Waker::noop());
                assert!(matches!(
                    writer.poll_write_chunk(&mut cx, &mut tail),
                    Poll::Ready(Ok(41))
                ));
                assert!(tail.is_empty());
                drop(tail);
                assert_eq!(pool.0.available_permits(), 512 - 41);
                assert!(
                    witness.upgrade().is_none(),
                    "retained the whole allocation for a tiny visible suffix"
                );
            }
            let mut body = [0; 41];
            peer.read_exact(&mut body).await?;
            assert_eq!(body, [73; 41]);
            let all = pool.0.clone().acquire_many_owned(512).await.unwrap();
            drop(all);
            Ok::<(), io::Error>(())
        })
        .await?
    }

    #[cfg(all(feature = "server", any(target_os = "linux", windows)))]
    #[tokio::test]
    async fn relay_retains_a_full_block_but_compacts_a_small_remainder() -> io::Result<()> {
        use crate::Request;
        use tokio::io::AsyncReadExt;
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            let (pool, config, server) = loopback(1024, crate::STREAM_RECEIVE_WINDOW)?;
            let client = config.connect().await?;
            let mut writer = client.open_tcp_fast("127.0.0.1:8080").await?;
            let Request::Tcp(req) = server.accept().await? else { panic!("expected TCP"); };
            let mut peer = req.accept().await?;
            for n in [256,128,127,7] {
                let owner:Arc<[u8]>=vec![91;256].into();
                let witness=Arc::downgrade(&owner);
                let mut data=Bytes::from_owner(owner).slice(256-n..);
                {
                    let mut cx=Context::from_waker(Waker::noop());
                    assert!(matches!(writer.poll_write_bounded_chunk(&mut cx,&mut data,256),Poll::Ready(Ok(m)) if m==n));
                    drop(data);
                    assert_eq!(pool.0.available_permits(),1024-n);
                    assert_eq!(witness.upgrade().is_some(),n>=128);
                }
                let mut body=vec![0;n];peer.read_exact(&mut body).await?;
                assert_eq!(body,vec![91;n]);
                let all=pool.0.clone().acquire_many_owned(1024).await.unwrap();
                assert!(witness.upgrade().is_none());
                drop(all);
            }
            Ok::<(),io::Error>(())
        }).await?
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
        // A pool may spill just one upload onto a second connection.
        // Count multiplexed connections together with the writers, before
        // making any decision to shrink the ordinary FIFO.
        pooled_writers: usize,
        multiplexed: usize,
        distant: usize,
        busy: bool,
        held: Option<OwnedSemaphorePermit>,
        // Outstanding loans count against the same target as parked
        // permits, even while the group is temporarily inactive.
        lent: usize,
    }

    impl State {
        fn park(&mut self, permit: OwnedSemaphorePermit) {
            if let Some(held) = self.held.as_mut() {
                held.merge(permit);
            } else {
                self.held = Some(permit);
            }
        }
    }

    // Only loans need a separate return path. The hot bulk
    // owner does not carry a new discriminator or check it on every ACK.
    pub(super) struct ParkedLoan {
        group: Arc<Group>,
        pub(super) bytes: Bytes,
        pub(super) permit: OwnedSemaphorePermit,
    }

    impl AsRef<[u8]> for ParkedLoan {
        fn as_ref(&self) -> &[u8] {
            &self.bytes
        }
    }

    impl Drop for ParkedLoan {
        fn drop(&mut self) {
            let n = self.permit.num_permits();
            let mut s = self.group.state.lock().unwrap();
            s.lent -= n;
            if s.busy {
                // Moving these bytes from lent back to held leaves their
                // sum unchanged, including any remaining collection debt.
                s.park(self.permit.split(n).expect("entire prefix"));
            }
            // Otherwise the permit returns to the FIFO after unlocking.
        }
    }

    #[derive(Default)]
    pub(super) struct Group {
        listener_park: Option<usize>,
        #[cfg(feature = "network-upload")]
        pub(super) network: std::sync::OnceLock<Arc<crate::network::Group>>,
        wide: AtomicBool,
        state: Mutex<State>,
        collecting: AtomicBool,
        replies: std::sync::atomic::AtomicUsize,
        resume: tokio::sync::Notify,
    }

    // For a sole pooled route, don't enter the wide regime during an
    // upload-only burst. Count live reverse halves only after real bytes
    // have reached TCP. There is no timer, task or connection reference.
    pub(crate) struct ReplyMeter {
        group: Arc<Group>,
        needed: usize,
    }

    impl ReplyMeter {
        pub(super) fn new(group: Arc<Group>) -> Self {
            Self {
                group,
                needed: Active::WARMUP,
            }
        }

        pub(crate) fn delivered(&mut self, n: usize) {
            if self.needed != 0 {
                self.needed = self.needed.saturating_sub(n);
                if self.needed == 0 {
                    self.group.replies.fetch_add(1, Ordering::AcqRel);
                }
            }
        }
    }

    impl Drop for ReplyMeter {
        fn drop(&mut self) {
            if self.needed == 0 {
                self.group.replies.fetch_sub(1, Ordering::AcqRel);
            }
        }
    }

    impl Group {
        // This is an entry condition. Already busy producers leave by
        // the usual idle, low-water and path-delay rules.
        pub(super) fn replies_ready(&self) -> bool {
            self.engaged() || self.replies.load(Ordering::Acquire) >= ENTER
        }
    }

    #[cfg(test)]
    #[test]
    fn only_delivered_responses_count_and_cancellation_removes_them() {
        let pool = UploadGroup::default().0;
        let group = pool.2.as_ref().unwrap();
        let mut writer = pool.writer();
        assert!(writer.reply_meter().is_none());
        assert!(writer.may_join());
        writer.local_limit = super::POOLED_READ;
        let mut replies: Vec<_> = (0..ENTER).map(|_| writer.reply_meter().unwrap()).collect();
        for r in &mut replies {
            r.delivered(Active::WARMUP - 1);
        }
        assert!(!writer.may_join());
        for (i, r) in replies.iter_mut().enumerate() {
            r.delivered(2);
            r.delivered(17);
            assert_eq!(group.replies.load(Ordering::Acquire), i + 1);
            assert_eq!(writer.may_join(), i + 1 == ENTER);
        }
        let writers: Vec<_> = (0..ENTER).map(|_| group.join(&pool.0)).collect();
        drop(replies);
        assert!(writer.may_join());
        assert_eq!(group.replies.load(Ordering::Acquire), 0);
        drop(writers);
        assert!(!writer.may_join());
        assert_eq!(pool.0.available_permits(), 32 * 1024 * 1024);
    }

    // One guard per active upload half. Never store a connection here.
    pub(crate) struct Active {
        group: Arc<Group>,
        pool: Arc<Semaphore>,
        near: bool,
        lane: Option<Arc<UploadLane>>,
    }

    // The limit counts live bulk blocks on a single QUIC connection,
    // not every writer queued for the shared retransmission budget.
    // Never hold a reference back to the connection from a queued block.
    pub(crate) struct UploadLane {
        writers: std::sync::atomic::AtomicUsize,
        allowance: Arc<Semaphore>,
        size: usize,
    }

    impl UploadLane {
        pub(crate) fn new() -> Arc<Self> {
            // In the busy group, leave at least 2 MiB of the ordinary
            // 8 MiB beyond the reach of one multiplexed uploader.
            Self::with_capacity(6 * 1024 * 1024)
        }

        pub(super) fn with_capacity(size: usize) -> Arc<Self> {
            Arc::new(Self {
                writers: Default::default(),
                allowance: Arc::new(Semaphore::new(size)),
                size,
            })
        }
    }

    struct HeldForLane {
        bytes: Bytes,
        _permit: OwnedSemaphorePermit,
    }

    impl AsRef<[u8]> for HeldForLane {
        fn as_ref(&self) -> &[u8] {
            &self.bytes
        }
    }

    impl Active {
        fn contended(&self, lane: &UploadLane) -> bool {
            self.wide() && lane.writers.load(Ordering::Acquire) > 1
        }

        // Test the actual grant. If it would block, dropping these bytes
        // immediately returns the common permit. Other lanes can run.
        pub(crate) fn claim(
            &self,
            bytes: Bytes,
            reserved: Option<OwnedSemaphorePermit>,
        ) -> Option<Bytes> {
            // Even after waiting, charge the owner sent to Quinn. A
            // compact suffix need not reference the input allocation.
            let permit = if let Some(mut permit) = reserved {
                if bytes.len() == permit.num_permits() {
                    permit
                } else {
                    // Return any excess, or retry a larger offer without
                    // holding an undersized reservation.
                    permit.split(bytes.len())?
                }
            } else {
                let Some(lane) = &self.lane else {
                    return Some(bytes);
                };
                if bytes.is_empty() || bytes.len() > lane.size || !self.contended(lane) {
                    return Some(bytes);
                }
                lane.allowance
                    .clone()
                    .try_acquire_many_owned(bytes.len() as u32)
                    .ok()?
            };
            Some(Bytes::from_owner(HeldForLane {
                bytes,
                _permit: permit,
            }))
        }

        // Keep our local queue position across notifications. Register
        // before checking activity so the last competing lane can wake us.
        async fn wait_share(&self, lane: &UploadLane, n: u32) -> Option<OwnedSemaphorePermit> {
            let request = lane.allowance.clone().acquire_many_owned(n);
            tokio::pin!(request);
            loop {
                let left = self.group.resume.notified();
                if !self.contended(lane) {
                    return None;
                }
                tokio::select! {
                    biased;
                    _ = left => continue,
                    permit = &mut request => return Some(permit.expect("permanent lane budget")),
                }
            }
        }

        // Only a writer turned away by its own lane waits here. No
        // global credit is held during the wait. STOP_SENDING or a lost
        // connection must still interrupt this write.
        pub(crate) async fn reserve_lane(
            &self,
            send: &SendStream,
            len: usize,
        ) -> io::Result<Option<OwnedSemaphorePermit>> {
            let Some(lane) = &self.lane else {
                return Ok(None);
            };
            if len == 0 || len > lane.size || !self.contended(lane) {
                return Ok(None);
            }
            let n = len as u32;
            if let Ok(grant) = lane.allowance.clone().try_acquire_many_owned(n) {
                return Ok(Some(grant));
            }
            tokio::select! {
                biased;
                e = send.stopped() => Err(match e {
                    Ok(Some(code)) => quinn::WriteError::Stopped(code),
                    Ok(None) => quinn::WriteError::ClosedStream,
                    Err(e) => e.into(),
                }.into()),
                next = self.wait_share(lane,n) => Ok(next),
            }
        }
    }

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
            if near == self.near {
                return;
            }
            let mut s = self.group.state.lock().unwrap();
            if near {
                s.distant -= 1;
            } else {
                s.distant += 1;
            }
            self.near = near;
            self.group.adjust(s, &self.pool);
        }

        pub(crate) fn wide(&self) -> bool {
            self.group.wide.load(Ordering::Acquire)
        }

        // A dormant producer must release both its bulk membership and
        // the empty staging buffer. Only Tokio's cancel-safe read_buf
        // adapter is restarted. The reader (including replay state) stays
        // in place, and Pending has not advanced the destination.
        pub(crate) async fn read(
            active: &mut Option<Self>,
            until_bulk: &mut usize,
            input: &mut (impl tokio::io::AsyncRead + Unpin),
            buf: &mut bytes::BytesMut,
            capacity: &mut usize,
        ) -> io::Result<usize> {
            use tokio::io::AsyncReadExt;
            if active.is_some() {
                let read = input.read_buf(buf);
                match tokio::time::timeout(std::time::Duration::from_secs(1), read).await {
                    Ok(value) => return value,
                    Err(_) => {
                        active.take();
                        *until_bulk = Self::WARMUP;
                        const IDLE: usize = 32 * 1024;
                        if buf.is_empty() && buf.capacity() > IDLE {
                            *capacity = IDLE;
                            *buf = bytes::BytesMut::with_capacity(IDLE);
                        }
                    }
                }
            }
            input.read_buf(buf).await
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

        #[cfg(test)]
        pub(super) fn join_path(self: &Arc<Self>, pool: &Arc<Semaphore>, near: bool) -> Active {
            self.register(pool, near, None)
        }
        pub(super) fn register(
            self: &Arc<Self>,
            pool: &Arc<Semaphore>,
            near: bool,
            lane: Option<Arc<UploadLane>>,
        ) -> Active {
            let mut s = self.state.lock().unwrap();
            s.writers += 1;
            if let Some(path) = &lane {
                s.pooled_writers += 1;
                if path.writers.fetch_add(1, Ordering::AcqRel) == 1 {
                    s.multiplexed += 1;
                }
            }
            if !near {
                s.distant += 1;
            }
            self.adjust(s, pool);
            Active {
                group: self.clone(),
                pool: pool.clone(),
                near,
                lane,
            }
        }
        // Never drop parked permits under the mutex: their release can
        // schedule an already waiting future, including on another runtime.
        fn adjust(&self, mut s: std::sync::MutexGuard<'_, State>, pool: &Arc<Semaphore>) {
            let competing = s.pooled_writers == 0 || s.multiplexed >= 2;
            if s.busy && (s.writers <= LEAVE || s.distant != 0 || !competing) {
                s.busy = false;
                self.wide.store(false, Ordering::Release);
                self.collecting.store(false, Ordering::Release);
                let parked = s.held.take();
                drop(s);
                drop(parked);
                self.resume.notify_waiters();
                return;
            }
            if s.writers >= ENTER && !s.busy && s.distant == 0 && competing {
                s.busy = true;
                self.wide.store(true, Ordering::Release);
                let target = self.parked_bytes() - s.lent;
                let n = pool.available_permits().min(target);
                if n != 0 {
                    s.held = pool.clone().try_acquire_many_owned(n as u32).ok();
                }
                let held = s.held.as_ref().map_or(0, |p| p.num_permits());
                self.collecting.store(held < target, Ordering::Release);
            }
        }

        pub(super) fn start(self: &Arc<Self>, len: usize) -> Option<ParkedLoan> {
            if self.listener_park.is_some() {
                return None;
            }
            self.lend(len, 1024 * 1024)
        }

        // Include all live prefix loans in this lower limit. Preserve
        // most of the client's 1 MiB for fresh streams even under load.
        pub(super) fn reply(self: &Arc<Self>, len: usize) -> Option<ParkedLoan> {
            self.lend(len, 256 * 1024)
        }

        fn lend(self: &Arc<Self>, len: usize, limit: usize) -> Option<ParkedLoan> {
            let mut s = self.state.lock().unwrap();
            let held = s.held.as_mut()?;
            if len == 0 || held.num_permits() < self.parked_bytes().saturating_sub(limit) + len {
                return None;
            }
            let permit = held.split(len)?;
            s.lent += len;
            Some(ParkedLoan {
                group: self.clone(),
                bytes: Bytes::new(),
                permit,
            })
        }

        pub(super) fn retire(&self, permit: &mut OwnedSemaphorePermit) {
            if !self.collecting.load(Ordering::Acquire) {
                return;
            }
            let mut s = self.state.lock().unwrap();
            if !s.busy {
                return;
            }
            let remaining =
                self.parked_bytes() - s.lent - s.held.as_ref().map_or(0, |p| p.num_permits());
            let n = remaining.min(permit.num_permits());
            if n != 0 {
                s.park(permit.split(n).expect("bounded by this permit"));
            }
            if remaining == n {
                self.collecting.store(false, Ordering::Release);
            }
        }
    }

    impl Drop for Active {
        fn drop(&mut self) {
            let mut s = self.group.state.lock().unwrap();
            let mut lone = false;
            if let Some(lane) = &self.lane {
                s.pooled_writers -= 1;
                if lane.writers.fetch_sub(1, Ordering::AcqRel) == 2 {
                    s.multiplexed -= 1;
                    lone = true;
                }
            }
            s.writers -= 1;
            if !self.near {
                s.distant -= 1;
            }
            self.group.adjust(s, &self.pool);
            // A remaining writer no longer shares this connection,
            // even if two other connections keep the group active.
            if lone {
                self.group.resume.notify_waiters();
            }
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        const MIB: usize = 1024 * 1024;

        #[tokio::test]
        async fn reserved_lane_tracks_the_actual_grant_across_resize_and_cancel() {
            let pool = UploadGroup::default().0;
            let tx = &pool.0;
            let group = pool.2.as_ref().unwrap();
            let a = UploadLane::with_capacity(512);
            let b = UploadLane::with_capacity(512);
            let active: Vec<_> = (0..ENTER)
                .map(|i| group.register(tx, true, Some(if i < 2 { a.clone() } else { b.clone() })))
                .collect();
            let claim = |n| Bytes::from(vec![0x16; n]);
            let ticket = active[0].wait_share(&a, 128).await;
            assert_eq!(a.allowance.available_permits(), 384);
            assert!(active[0].claim(claim(256), ticket).is_none());
            assert_eq!(a.allowance.available_permits(), 512);
            let ticket = active[0].wait_share(&a, 256).await;
            let retained = active[0].claim(claim(128), ticket).unwrap();
            assert_eq!(a.allowance.available_permits(), 384);
            let slice = retained.slice(..1);
            drop(retained);
            assert!(active[1].claim(claim(385), None).is_none());
            assert_eq!(a.allowance.available_permits(), 384);
            drop(slice);
            assert_eq!(a.allowance.available_permits(), 512);
            let ticket = active[0].wait_share(&a, 512).await;
            assert_eq!(a.allowance.available_permits(), 0);
            drop(ticket);
            assert_eq!(a.allowance.available_permits(), 512);
        }

        #[tokio::test]
        async fn pooled_upload_requires_two_multiplexed_connections() {
            let pool = UploadGroup::default().0;
            let tx = &pool.0;
            let a = UploadLane::new();
            let b = UploadLane::new();
            let c = UploadLane::new();
            let attach = |lane: &Arc<UploadLane>| {
                let mut w = pool.writer();
                w.local_limit = super::POOLED_READ;
                w.begin_path(true, Some(lane.clone())).unwrap()
            };
            let mut first: Vec<_> = (0..ENTER - 1).map(|_| attach(&a)).collect();
            let extra = attach(&b);
            assert!(
                !first[0].wide(),
                "one overflow upload is not a second multiplexed producer"
            );
            let lone = attach(&c);
            assert_eq!(tx.available_permits(), 32 * MIB);
            let busy = attach(&b);
            assert!(first[0].wide());
            assert_eq!(tx.available_permits(), 8 * MIB);
            let held = a
                .allowance
                .clone()
                .try_acquire_many_owned(a.size as u32)
                .unwrap();
            {
                let mut old = std::pin::pin!(first[0].wait_share(&a, 128));
                assert!(futures_util::poll!(&mut old).is_pending());
                drop(busy);
                assert!(old.await.is_none());
            }
            drop(held);
            assert!(!first[0].wide());
            assert_eq!(tx.available_permits(), 32 * MIB);
            let fresh = attach(&c);
            assert!(first[0].wide());
            assert_eq!(tx.available_permits(), 8 * MIB);
            drop((fresh, lone, extra));
            assert!(!first[0].wide());
            first.push(attach(&a));
            assert!(!first[0].wide());
            drop(first);
            assert_eq!(a.writers.load(Ordering::Acquire), 0);
            assert_eq!(tx.available_permits(), 32 * MIB);
        }

        #[tokio::test]
        async fn a_waiting_lane_releases_on_loss_of_competition_or_path_change() {
            let pool = UploadGroup::default().0;
            let a = UploadLane::with_capacity(4 * MIB);
            let b = UploadLane::with_capacity(4 * MIB);
            let group = pool.2.as_ref().unwrap();
            let tx = &pool.0;
            let _active: Vec<_> = (0..ENTER - 4).map(|_| group.join(tx)).collect();
            let first = group.register(tx, true, Some(a.clone()));
            assert!(!first.contended(&a));
            let second = group.register(tx, true, Some(a.clone()));
            assert!(!first.contended(&a));
            let mut other = group.register(tx, true, Some(b.clone()));
            assert!(!first.contended(&a));
            let _busy = group.register(tx, true, Some(b.clone()));
            assert!(first.contended(&a));
            let mut held = a
                .allowance
                .clone()
                .try_acquire_many_owned((4 * MIB) as u32)
                .unwrap();
            let mut waiting = std::pin::pin!(first.wait_share(&a, 128));
            assert!(futures_util::poll!(&mut waiting).is_pending());
            assert_eq!(tx.available_permits(), 8 * MIB);
            assert_eq!(b.allowance.available_permits(), 4 * MIB);
            drop(held.split(64));
            assert!(futures_util::poll!(&mut waiting).is_pending());
            other.update(false);
            assert!(waiting.await.is_none());
            assert_eq!(tx.available_permits(), 32 * MIB);
            assert_eq!(a.allowance.available_permits(), 64);
            other.update(true);
            {
                let mut cancel = std::pin::pin!(first.wait_share(&a, 128));
                assert!(futures_util::poll!(&mut cancel).is_pending());
            }
            assert_eq!(a.allowance.available_permits(), 64);
            {
                let mut wait = std::pin::pin!(first.wait_share(&a, 128));
                assert!(futures_util::poll!(&mut wait).is_pending());
                drop(other);
                assert!(wait.await.is_none());
            }
            let _p = group.register(tx, true, Some(b.clone()));
            {
                let mut wait = std::pin::pin!(first.wait_share(&a, 128));
                assert!(futures_util::poll!(&mut wait).is_pending());
                drop(second);
                assert!(wait.await.is_none());
            }
            drop(held);
            assert_eq!(a.allowance.available_permits(), 4 * MIB);
        }

        #[tokio::test]
        async fn lane_admission_preserves_fifo_and_follows_the_last_acknowledged_slice() {
            let pool = UploadGroup::default().0;
            let a = UploadLane::with_capacity(4 * MIB);
            let b = UploadLane::with_capacity(4 * MIB);
            let group = pool.2.as_ref().unwrap();
            let tx = &pool.0;
            let active: Vec<_> = (0..ENTER)
                .map(|i| group.register(tx, true, Some(if i < 2 { a.clone() } else { b.clone() })))
                .collect();
            let rest = a
                .allowance
                .clone()
                .try_acquire_many_owned((4 * MIB - 128) as u32)
                .unwrap();
            let part = a.allowance.clone().try_acquire_many_owned(128).unwrap();
            let block = Bytes::from_owner(HeldForLane {
                bytes: Bytes::from_static(&[0x5a; 128]),
                _permit: part,
            });
            let tail = block.slice(127..);
            drop(block);
            let mut large = std::pin::pin!(active[0].wait_share(&a, 128));
            let mut small = std::pin::pin!(active[1].wait_share(&a, 64));
            assert!(futures_util::poll!(&mut large).is_pending());
            assert!(futures_util::poll!(&mut small).is_pending());
            drop(tail);
            assert!(futures_util::poll!(&mut small).is_pending());
            drop(large.await.unwrap());
            drop(small.await.unwrap());
            assert_eq!(a.allowance.available_permits(), 128);
            drop(rest);
            assert_eq!(a.allowance.available_permits(), 4 * MIB);
        }

        #[test]
        fn near_boundary_and_hysteresis_survive_one_distant_writer() {
            use std::time::Duration;
            let min = Duration::from_millis(6);
            let current = Duration::from_millis(24);
            let epsilon = Duration::from_nanos(1);
            assert!(Active::near((min, current)));
            assert!(!Active::near((Duration::ZERO, current)));
            assert!(!Active::near((min + epsilon, current)));
            assert!(!Active::near((min, current + epsilon)));
            let pool = UploadGroup::default().0;
            let free = &pool.0;
            let group = pool.2.as_ref().unwrap();
            let mut guards: Vec<_> = (0..31).map(|_| group.join(free)).collect();
            assert!(!guards[0].wide());
            guards.push(group.join(free));
            assert!(guards[0].wide());
            let mut peer = group.join(free);
            assert!(peer.wide());
            peer.update(false);
            assert_eq!(free.available_permits(), 32 * MIB);
            assert!(!guards[0].wide());
            drop(peer);
            assert_eq!(free.available_permits(), 8 * MIB);
            guards.truncate(25);
            assert!(guards[0].wide());
            guards.truncate(24);
            assert!(!guards[0].wide());
            assert_eq!(free.available_permits(), 32 * MIB);
        }

        #[tokio::test]
        async fn cancelled_network_grant_keeps_the_next_writer_live_across_a_path_change() {
            const LARGE: usize = 256 * 1024;
            const SMALL: usize = 32 * 1024;
            let pool = UploadGroup::default().0;
            let free = &pool.0;
            let group = pool.2.as_ref().unwrap();
            let mut active: Vec<_> = (0..ENTER).map(|_| group.join(free)).collect();
            assert!(active[0].wide());
            let taken = free
                .clone()
                .try_acquire_many_owned((8 * MIB - SMALL) as u32)
                .unwrap();
            let make = |n| Bytes::from(vec![0xa1; n]);
            let mut cx = Context::from_waker(Waker::noop());
            let mut first = pool.writer();
            let mut next = pool.writer();
            first.first = 0;
            next.first = 0;
            first.local_limit = LARGE;
            assert!(first.retain(&mut cx, LARGE, make).is_pending());
            assert!(next.retain(&mut cx, SMALL, make).is_pending());
            assert_eq!(free.available_permits(), 0);
            drop(first);
            let Poll::Ready(Ok(block)) = next.retain(&mut cx, SMALL, make) else {
                panic!("partial grant stranded after cancellation");
            };
            let tail = block.slice(SMALL - 1..);
            drop(block);
            active[0].update(false);
            assert!(!active[1].wide());
            assert_eq!(free.available_permits(), 24 * MIB);
            active[0].update(true);
            assert!(active[1].wide());
            assert_eq!(free.available_permits(), 0);
            drop(tail);
            assert_eq!(free.available_permits(), SMALL);
            drop((taken, next, active));
            assert_eq!(free.available_permits(), 32 * MIB);
        }

        #[tokio::test]
        async fn network_sized_blocks_return_all_credit_when_the_group_drains() {
            let pool = UploadGroup::default().0;
            let tx = pool.0.clone();
            let group = pool.2.as_ref().unwrap();
            let active: Vec<_> = (0..ENTER).map(|_| group.join(&tx)).collect();
            let mut cx = Context::from_waker(Waker::noop());
            let make = |n| Bytes::from(vec![1; n]);
            let mut writers: Vec<_> = (0..ENTER).map(|_| pool.writer()).collect();
            for writer in &mut writers {
                writer.local_limit = 256 * 1024;
                writer.first = 0;
            }
            let mut slices = Vec::new();
            for writer in &mut writers {
                let Poll::Ready(Ok(bytes)) = writer.retain(&mut cx, 512 * 1024, make) else {
                    panic!("unexpected wait");
                };
                assert_eq!(bytes.len(), 256 * 1024);
                slices.push(bytes.slice(..1));
            }
            assert_eq!(tx.available_permits(), 0);
            let mut blocked = pool.writer();
            blocked.first = 0;
            assert!(blocked.retain(&mut cx, 4096, make).is_pending());
            drop(blocked);
            drop(active);
            assert_eq!(tx.available_permits(), 24 * MIB);
            drop(slices);
            assert_eq!(tx.available_permits(), 32 * MIB);
        }

        #[tokio::test]
        async fn ordinary_ack_wakes_the_oldest_writer_while_a_prefix_is_still_out() {
            use std::task::Wake;
            struct Signal(AtomicBool);
            impl Wake for Signal {
                fn wake(self: Arc<Self>) {
                    self.0.store(true, Ordering::Release);
                }
            }

            const BLOCK: usize = 8192;
            let pool = UploadGroup::default().0;
            let tx = &pool.0;
            let mut bulk = pool.writer();
            bulk.first = 0;
            let mut live = vec![bulk.begin_bulk().unwrap()];
            let group = pool.2.as_ref().unwrap();
            live.extend((1..ENTER).map(|_| group.join(tx)));
            let held = tx
                .clone()
                .try_acquire_many_owned((8 * MIB - BLOCK) as u32)
                .unwrap();
            let make = |n| Bytes::from(vec![0x63; n]);
            let mut cx = Context::from_waker(Waker::noop());
            let Poll::Ready(Ok(old)) = bulk.retain(&mut cx, BLOCK, make) else {
                panic!("last ordinary block");
            };
            let mut oldest = pool.writer();
            oldest.first = 0;
            let signal = Arc::new(Signal(AtomicBool::new(false)));
            let waker = Waker::from(signal.clone());
            assert!(
                oldest
                    .retain(&mut Context::from_waker(&waker), BLOCK, make)
                    .is_pending()
            );
            let Poll::Ready(Ok(start)) = pool.writer().retain(&mut cx, BLOCK, make) else {
                panic!("short prefix should borrow");
            };
            let tail = start.slice(BLOCK - 1..);
            drop(start);
            assert!(bulk.retain(&mut cx, BLOCK, make).is_pending());
            assert!(!signal.0.load(Ordering::Acquire));

            // Only the ordinary ACK can wake the first waiter. The owner
            // of the borrowed prefix still has an unacknowledged slice.
            drop(old);
            assert!(
                signal.0.load(Ordering::Acquire),
                "ordinary ACK bypassed the FIFO"
            );
            assert!(bulk.retain(&mut cx, BLOCK, make).is_pending());
            let Poll::Ready(Ok(next)) = oldest.retain(&mut cx, BLOCK, make) else {
                panic!("older writer lost its grant");
            };
            drop(tail);
            assert!(bulk.retain(&mut cx, BLOCK, make).is_pending());
            drop(next);
            let Poll::Ready(Ok(last)) = bulk.retain(&mut cx, BLOCK, make) else {
                panic!("second writer stranded");
            };
            drop((held, last, live));
            assert_eq!(tx.available_permits(), 32 * MIB);
        }

        #[tokio::test]
        async fn unacknowledged_starts_count_toward_the_limit_across_group_transitions() {
            const BLOCK: usize = 8192;
            let pool = UploadGroup::default().0;
            let tx = &pool.0;
            let mut bulk = pool.writer();
            bulk.first = 0;
            let mut leader = bulk.begin_bulk().unwrap();
            let group = pool.2.as_ref().unwrap();
            let others: Vec<_> = (1..ENTER).map(|_| group.join(tx)).collect();
            let rest = tx
                .clone()
                .try_acquire_many_owned((8 * MIB - BLOCK) as u32)
                .unwrap();
            let make = |n| Bytes::from(vec![0x41; n]);
            let mut cx = Context::from_waker(Waker::noop());
            let Poll::Ready(Ok(old)) = bulk.retain(&mut cx, BLOCK, make) else {
                panic!("ordinary grant");
            };
            let mut tails = Vec::new();
            for _ in 0..MIB / BLOCK {
                let Poll::Ready(Ok(start)) = pool.writer().retain(&mut cx, BLOCK, make) else {
                    panic!("short grant");
                };
                tails.push(start.slice(..1));
            }
            drop(old);
            assert!(group.start(BLOCK).is_none(), "lent more than 1 MiB");
            assert_eq!(tx.available_permits(), BLOCK);
            leader.update(false);
            drop(rest);
            assert_eq!(tx.available_permits(), 31 * MIB);
            leader.update(true);
            assert_eq!(tx.available_permits(), 8 * MIB);
            assert!(group.start(BLOCK).is_none());
            drop(tails.pop());
            let replacement = group.start(BLOCK).expect("prefix credit was not returned");
            assert!(group.start(1).is_none());
            drop((leader, others));
            assert_eq!(tx.available_permits(), 31 * MIB);
            drop((replacement, tails));
            assert_eq!(tx.available_permits(), 32 * MIB);
        }

        #[tokio::test]
        async fn ordinary_ack_only_fills_a_real_shortfall_while_a_prefix_is_lent() {
            const BLOCK: usize = 8192;
            let pool = UploadGroup::default().0;
            let tx = &pool.0;
            let group = pool.2.as_ref().unwrap();
            let mut held = tx
                .clone()
                .try_acquire_many_owned((8 * MIB + 2 * BLOCK) as u32)
                .unwrap();
            let live: Vec<_> = (0..ENTER).map(|_| group.join(tx)).collect();
            assert!(group.collecting.load(Ordering::Acquire));
            let prefix = group.start(BLOCK).unwrap();
            let mut queued = std::pin::pin!(tx.clone().acquire_many_owned(BLOCK as u32));
            assert!(futures_util::poll!(&mut queued).is_pending());
            let mut returned = held.split(3 * BLOCK).unwrap();
            group.retire(&mut returned);
            assert_eq!(returned.num_permits(), BLOCK);
            assert!(!group.collecting.load(Ordering::Acquire));
            drop(returned);
            let Poll::Ready(Ok(first)) = futures_util::poll!(&mut queued) else {
                panic!("genuine excess missed the oldest request");
            };
            drop(prefix);
            assert_eq!(tx.available_permits(), 0);
            drop((held, first));
            assert_eq!(tx.available_permits(), 8 * MIB);
            drop(live);
            assert_eq!(tx.available_permits(), 32 * MIB);
        }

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
        async fn dormant_upload_releases_membership_and_empty_storage_without_losing_input() {
            let pool = UploadGroup::default().0;
            let tx = pool.0.clone();
            let ctrl = pool.2.as_ref().unwrap();
            let mut guards: Vec<_> = (0..ENTER).map(|_| ctrl.join(&tx)).collect();
            let mut active = guards.pop();
            guards.truncate(LEAVE);
            assert!(guards[0].wide());
            let mut bytes = 0;
            use tokio::io::AsyncWriteExt;
            let (mut app, mut reader) = tokio::io::duplex(16);
            let mut capacity = 512 * 1024;
            let mut buf = bytes::BytesMut::with_capacity(capacity);
            let read = Active::read(
                &mut active,
                &mut bytes,
                &mut reader,
                &mut buf,
                &mut capacity,
            );
            let send = async {
                tokio::time::sleep(std::time::Duration::from_secs(2)).await;
                assert_eq!(tx.available_permits(), 32 * MIB);
                app.write_all(b"resume").await.unwrap();
            };
            let (count, ()) = tokio::join!(read, send);
            assert_eq!(count.unwrap(), 6);
            assert_eq!(&buf[..], b"resume");
            assert_eq!(capacity, 32 * 1024);
            assert_eq!(buf.capacity(), capacity);
            buf.clear();
            drop(app);
            assert_eq!(
                Active::read(
                    &mut active,
                    &mut bytes,
                    &mut reader,
                    &mut buf,
                    &mut capacity
                )
                .await
                .unwrap(),
                0
            );
            assert_eq!(bytes, Active::WARMUP);
            assert!(active.is_none());
            assert!(!guards[0].wide());
        }

        #[tokio::test(start_paused = true)]
        async fn one_short_read_does_not_discard_the_wide_buffer() {
            use tokio::io::AsyncWriteExt;
            let pool = UploadGroup::default().0;
            let mut active = pool.writer().begin_bulk();
            let mut left = Active::RECHECK;
            let mut capacity = 512 * 1024;
            let mut buf = bytes::BytesMut::with_capacity(capacity);
            let address = buf.as_ptr() as usize;
            let (mut app, mut input) = tokio::io::duplex(16);
            let read = Active::read(&mut active, &mut left, &mut input, &mut buf, &mut capacity);
            let send = async {
                tokio::time::sleep(std::time::Duration::from_millis(900)).await;
                app.write_all(b"x").await.unwrap();
            };
            assert_eq!(tokio::join!(read, send).0.unwrap(), 1);
            assert!(active.is_some());
            assert_eq!(left, Active::RECHECK);
            assert_eq!(buf.capacity(), 512 * 1024);
            assert_eq!(buf.as_ptr() as usize, address);
            assert_eq!(&buf[..], b"x");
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
                let (_app, mut input) = tokio::io::duplex(16);
                let mut capacity = 512 * 1024;
                let mut buf = bytes::BytesMut::with_capacity(capacity);
                Active::read(&mut active, &mut n, &mut input, &mut buf, &mut capacity)
                    .await
                    .unwrap();
            });
            assert!(futures_util::poll!(&mut handle).is_pending());
            assert_eq!(tx.available_permits(), 8 * MIB);
            drop(handle);
            assert_eq!(tx.available_permits(), 32 * MIB);
        }

        #[cfg(feature = "server")]
        #[tokio::test]
        async fn listener_accounts_for_awakened_but_unpolled_grants() {
            use std::{sync::atomic::AtomicUsize, task::Wake};

            #[derive(Default)]
            struct Ready(AtomicUsize);
            impl Wake for Ready {
                fn wake(self: Arc<Self>) {
                    self.0.fetch_add(1, Ordering::Relaxed);
                }
            }

            const BLOCK: usize = MIB / 2;
            let pool = Pool::listener(64 * MIB);
            let mut active = Vec::new();
            let mut writers: Vec<_> = (0..100)
                .map(|_| {
                    let mut w = pool.writer();
                    w.first = 0;
                    w.local_limit = BLOCK;
                    active.push(w.begin_bulk().unwrap());
                    w
                })
                .collect();
            let ready = Arc::new(Ready::default());
            let waker = Waker::from(ready.clone());
            let mut cx = Context::from_waker(&waker);
            let make = |n| Bytes::from(vec![0x54; n]);
            let main = &pool.0;
            let reserve = &pool.1.as_ref().unwrap().bytes;
            assert_eq!(main.available_permits(), 16 * BLOCK);
            let mut held = Vec::new();
            for w in &mut writers[..16] {
                let Poll::Ready(Ok(block)) = w.retain(&mut cx, BLOCK, make) else {
                    panic!("full grant expected");
                };
                held.push(block);
            }
            let mut waiting = writers.split_off(16);
            for w in &mut waiting {
                assert!(w.retain(&mut cx, BLOCK, make).is_pending());
            }
            let last = held.pop().unwrap();
            let tail = last.slice(BLOCK - 1..);
            drop(last);
            assert_eq!(ready.0.load(Ordering::Relaxed), 0);
            drop(tail);
            // There are now only 15 payload owners. The oldest waiter
            // already owns the other slot, before the driver polls it.
            assert_eq!(ready.0.load(Ordering::Relaxed), 1);
            assert_eq!(main.available_permits(), 0);
            let Poll::Ready(Ok(header)) = pool.writer().retain(&mut cx, 4096, make) else {
                panic!("short request stranded behind bulk");
            };
            assert_eq!(reserve.available_permits(), 16 * MIB - 4096);

            // Cancellation after wake must pass the entire slot on exactly once.
            drop(waiting.remove(0));
            assert_eq!(ready.0.load(Ordering::Relaxed), 2);
            assert_eq!(main.available_permits(), 0);
            assert!(waiting[1].retain(&mut cx, BLOCK, make).is_pending());
            let Poll::Ready(Ok(next)) = waiting[0].retain(&mut cx, BLOCK, make) else {
                panic!("missing grant after cancellation");
            };
            assert_eq!(next.len(), BLOCK);
            drop(waiting);
            assert_eq!(main.available_permits(), 0);
            drop((held, next));
            assert_eq!(main.available_permits(), 8 * MIB);
            drop((writers, active));
            assert_eq!(main.available_permits(), 48 * MIB);
            drop(header);
            assert_eq!(reserve.available_permits(), 16 * MIB);
        }

        #[cfg(feature = "server")]
        #[tokio::test]
        async fn mixed_size_bulk_grants_keep_fifo_order_until_the_last_slice_drops() {
            const SMALL: usize = 128 * 1024;
            const LARGE: usize = 4 * SMALL;
            let pool = Pool::listener(64 * MIB);
            let mut guards = Vec::new();
            let mut writers: Vec<_> = (0..ENTER)
                .map(|_| {
                    let mut w = pool.writer();
                    w.first = 0;
                    w.local_limit = LARGE;
                    guards.push(w.begin_bulk().unwrap());
                    w
                })
                .collect();
            let shared = pool.0.clone();
            assert_eq!(shared.available_permits(), 8 * MIB);
            let occupied = shared
                .clone()
                .try_acquire_many_owned((8 * MIB - LARGE) as u32)
                .unwrap();
            let mut cx = Context::from_waker(Waker::noop());
            let make = |n| Bytes::from(vec![0x67; n]);
            let Poll::Ready(Ok(first)) = writers[0].retain(&mut cx, SMALL, make) else {
                panic!("first grant");
            };
            let Poll::Ready(Ok(second)) = writers[1].retain(&mut cx, LARGE - SMALL, make) else {
                panic!("second grant");
            };
            let tail = second.slice(second.len() - 1..);
            drop(second);
            assert!(writers[2].retain(&mut cx, LARGE, make).is_pending());
            assert!(writers[3].retain(&mut cx, SMALL, make).is_pending());
            // Enough returned for the smaller request, but the older
            // waiter owns that partial grant. An opener has a separate path.
            drop(first);
            assert_eq!(shared.available_permits(), 0);
            assert!(writers[3].retain(&mut cx, SMALL, make).is_pending());
            let Poll::Ready(Ok(prefix)) = pool.writer().retain(&mut cx, 4096, make) else {
                panic!("opening blocked behind bulk");
            };
            assert_eq!(prefix.len(), 4096);
            assert!(writers[2].retain(&mut cx, LARGE, make).is_pending());
            drop(tail);
            assert!(writers[3].retain(&mut cx, SMALL, make).is_pending());
            let Poll::Ready(Ok(grant)) = writers[2].retain(&mut cx, LARGE, make) else {
                panic!("lost FIFO position");
            };
            assert_eq!(grant.len(), LARGE);
            drop(grant);
            let Poll::Ready(Ok(next)) = writers[3].retain(&mut cx, SMALL, make) else {
                panic!("second waiter stranded");
            };
            assert_eq!(next.len(), SMALL);
            assert_eq!(shared.available_permits(), LARGE - SMALL);
            drop((next, prefix, occupied, writers, guards));
            assert_eq!(shared.available_permits(), 48 * MIB);
            assert_eq!(pool.1.as_ref().unwrap().bytes.available_permits(), 16 * MIB);
        }

        #[cfg(feature = "server")]
        #[tokio::test]
        async fn replies_do_not_pass_an_existing_grant_or_take_opening_credit() {
            for listener in [false, true] {
                let pool = if listener {
                    Pool::listener(64 * MIB)
                } else {
                    UploadGroup::default().0
                };
                let shared = &pool.0;
                let total = shared.available_permits();
                let group = pool.2.as_ref().unwrap();
                let live: Vec<_> = (0..ENTER).map(|_| group.join(shared)).collect();
                let mut writer = pool.writer();
                writer.first = 0;
                assert!(writer.reply_loan(512).is_none());
                let mut holding = shared
                    .clone()
                    .try_acquire_many_owned((8 * MIB) as u32)
                    .unwrap();
                assert!(writer.reply_loan(0).is_none());
                assert!(writer.reply_loan(1025).is_none());
                writer.first = if listener { 1 } else { 56 * 1024 + 1 };
                assert!(writer.reply_loan(512).is_none());
                writer.first = 0;
                let mut cx = Context::from_waker(Waker::noop());
                assert!(
                    writer
                        .retain(&mut cx, 1024, |_| unreachable!())
                        .is_pending()
                );
                assert!(writer.reply_loan(1).is_none());
                drop(holding.split(1024).unwrap());
                assert!(writer.reply_loan(1).is_none());
                let Poll::Ready(Ok(data)) =
                    writer.retain(&mut cx, 1024, |n| Bytes::from(vec![1; n]))
                else {
                    panic!("oldest grant lost")
                };
                assert_eq!(data.len(), 1024);
                let mut loans: Vec<_> =
                    (0..256).map(|_| writer.reply_loan(1024).unwrap()).collect();
                assert!(writer.reply_loan(1).is_none());
                if listener {
                    let reserve = pool.1.as_ref().unwrap();
                    assert_eq!(reserve.bytes.available_permits(), reserve.capacity);
                    let mut fresh = pool.writer();
                    let Poll::Ready(Ok(start)) =
                        fresh.retain(&mut cx, 8192, |n| Bytes::from(vec![3; n]))
                    else {
                        panic!("new response queued")
                    };
                    assert_eq!(
                        reserve.bytes.available_permits(),
                        reserve.capacity - start.len()
                    );
                } else {
                    let opening = group.start(8192).expect("start space remains");
                    assert!(writer.reply_loan(1).is_none());
                    drop(opening);
                }
                let mut kept = loans.pop().unwrap();
                kept.bytes = Bytes::from(vec![2; 1024]);
                let last = Bytes::from_owner(kept).slice(1023..);
                assert!(writer.reply_loan(1).is_none());
                // Lose and regain activity with loans still held.
                drop(live);
                assert_eq!(shared.available_permits(), total - 8 * MIB - 256 * 1024);
                let live: Vec<_> = (0..ENTER).map(|_| group.join(shared)).collect();
                assert!(writer.reply_loan(1).is_none());
                drop(last);
                assert!(writer.reply_loan(1024).is_some());
                drop((data, holding, loans, live));
                assert_eq!(shared.available_permits(), total);
            }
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
pub(crate) use elasticity::{Active, UploadLane};
