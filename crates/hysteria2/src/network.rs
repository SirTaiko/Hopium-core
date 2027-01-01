//! Optional admission for sustained uploads from a network TCP peer.
//! Keep the 32 MiB retained-payload pool and its opening credit independent.
use crate::{
    Stream,
    client::Lifetime,
    credit::{Active, Writer},
};
use bytes::{Bytes, BytesMut};
use futures_util::FutureExt;
use quinn::SendStream;
use quinn_proto::FirstSendCredit;
use std::{
    collections::HashMap,
    future::poll_fn,
    io,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    task::Poll,
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncReadExt},
    sync::{Notify, OwnedSemaphorePermit, Semaphore},
};

pub(super) const BLOCK: usize = 192 * 1024;
const ORDINARY: usize = 32 * 1024;
const MIN_CHARGE: usize = 16 * 1024;
// Admit at most 64 full prefetches while the ordinary 32 MiB pool
// continues to cover every accepted byte retained by the transport.
const BUDGET: usize = 12 * 1024 * 1024;
pub(crate) const ENTER: usize = 32;
const LEAVE: usize = 24;

#[derive(Default)]
struct Members {
    upload: HashMap<usize, usize>,
    download: HashMap<usize, usize>,
    suspended: bool,
    last_upload_join: Option<tokio::time::Instant>,
    staggered: bool,
}

/// One group per eligible configuration. Never retain a connection handle
/// in a transmit marker. Its only reference is to the refund semaphore.
pub(crate) struct Group {
    required: usize,
    routes: AtomicUsize,
    members: Mutex<Members>,
    enabled: AtomicBool,
    released: Notify,
    slots: Arc<Semaphore>,
    refund: Arc<dyn Fn(usize) + Send + Sync>,
}

#[cfg(test)]
impl Default for Group {
    fn default() -> Self {
        Self::with_routes(ENTER)
    }
}

impl Group {
    pub(crate) fn route(&self) -> usize {
        self.routes.fetch_add(1, Ordering::Relaxed)
    }

    pub(crate) fn with_routes(routes: usize) -> Self {
        let slots = Arc::new(Semaphore::new(BUDGET));
        let pool = slots.clone();
        Self {
            required: routes.max(ENTER),
            routes: AtomicUsize::new(0),
            members: Mutex::default(),
            enabled: AtomicBool::new(false),
            released: Notify::new(),
            slots,
            refund: Arc::new(move |n| pool.add_permits(n)),
        }
    }

    fn active(&self) -> bool {
        self.enabled.load(Ordering::Acquire)
    }

    fn change(&self, id: usize, upload: bool, join: bool) {
        let mut deferred = false;
        let mut members = self.members.lock().unwrap();
        // Avoid enabling a different admission policy on top of TCP
        // queues already built by a partial batch. A second session on
        // the same route is not an independent source. A busy group is
        // never switched off merely because another writer appeared.
        if upload && join && !members.upload.contains_key(&id) {
            let now = tokio::time::Instant::now();
            let gap = members
                .last_upload_join
                .replace(now)
                .is_some_and(|last| now.saturating_duration_since(last) >= Duration::from_secs(1));
            if gap && members.upload.len() >= ENTER && !self.active() && !members.staggered {
                members.staggered = true;
                deferred = true;
            }
        }
        let counts = if upload {
            &mut members.upload
        } else {
            &mut members.download
        };
        if join {
            *counts.entry(id).or_default() += 1;
        } else {
            let count = counts.get_mut(&id).expect("registered network producer");
            *count -= 1;
            if *count == 0 {
                counts.remove(&id);
            }
        }
        let ready = members.upload.len().min(members.download.len());
        if members.upload.len() <= LEAVE {
            members.staggered = false;
        }
        if deferred {
            drop(members);
            tracing::debug!("Hysteria2 network upload group changed");
            return;
        }
        if ready >= self.required
            && !members.suspended
            && !members.staggered
            && !self.enabled.swap(true, Ordering::AcqRel)
        {
            drop(members);
            tracing::debug!("Hysteria2 network upload group enabled");
        } else if ready <= LEAVE {
            members.suspended = false;
            if self.enabled.swap(false, Ordering::AcqRel) {
                drop(members);
                self.released.notify_waiters();
            }
        }
    }

    // A peer can stop sending acknowledgements. Never let a secondary
    // scheduler freeze all other producers until the QUIC idle timeout.
    // The original FIFO is still mandatory, including for previously
    // issued data. Re-arm only after the busy group has drained.
    fn suspend(&self) {
        let mut members = self.members.lock().unwrap();
        if self.enabled.swap(false, Ordering::AcqRel) {
            members.suspended = true;
            drop(members);
            self.released.notify_waiters();
            tracing::debug!("Hysteria2 network upload group suspended");
        }
    }

    // Keep a single place in the FIFO across notifications. No waiter
    // should stay behind an unrelated stalled stream after the group shrinks.
    async fn wait(&self, n: u32) -> Option<OwnedSemaphorePermit> {
        let request = self.slots.clone().acquire_many_owned(n);
        tokio::pin!(request);
        loop {
            let release = self.released.notified();
            if !self.active() {
                return None;
            }
            tokio::select! {
                biased;
                _ = release => continue,
                result = &mut request => return Some(result.expect("permanent dispatch budget")),
            }
        }
    }

    async fn take(&self, n: usize, send: &SendStream) -> io::Result<Option<OwnedSemaphorePermit>> {
        debug_assert!((1..=BLOCK).contains(&n));
        if !self.active() {
            return Ok(None);
        }
        if let Ok(permit) = self.slots.clone().try_acquire_many_owned(n as u32) {
            return Ok(Some(permit));
        }
        tokio::select! {
            biased;
            result = send.stopped() => Err(match result {
                Ok(Some(code)) => quinn::WriteError::Stopped(code),
                Ok(None) => quinn::WriteError::ClosedStream,
                Err(error) => error.into(),
            }.into()),
            permit = tokio::time::timeout(Duration::from_secs(1),self.wait(n as u32)) => match permit {
                Ok(permit) => Ok(permit),
                Err(_) => {
                    self.suspend();
                    Ok(None)
                }
            },
        }
    }

    // Transfer the exact charge to a non-clonable RAII owner. One shared
    // callback for the entire group, no allocation per accepted write.
    fn transfer(&self, permit: OwnedSemaphorePermit, n: usize) -> FirstSendCredit {
        let amount = permit.num_permits();
        debug_assert!(n <= amount);
        let mut permit = permit;
        if amount > n {
            drop(permit.split(amount - n).expect("unused capacity"));
        }
        let credit = FirstSendCredit::new(permit.num_permits(), self.refund.clone());
        permit.forget();
        credit
    }
}

pub(crate) struct Participation {
    group: Arc<Group>,
    id: usize,
    upload: bool,
    remaining: usize,
    joined: bool,
}

impl Participation {
    fn new(group: Arc<Group>, id: usize, upload: bool) -> Self {
        Self {
            group,
            id,
            upload,
            remaining: Active::WARMUP,
            joined: false,
        }
    }
    fn set(&mut self, join: bool) {
        if self.joined != join {
            self.group.change(self.id, self.upload, join);
            self.joined = join;
        }
    }
    fn idle(&mut self) {
        self.set(false);
        self.remaining = Active::WARMUP;
    }
    pub(crate) fn received(&mut self, n: usize) {
        if !self.joined {
            self.remaining = self.remaining.saturating_sub(n);
            if self.remaining == 0 {
                self.set(true);
            }
        }
    }
    fn sent(&mut self, n: usize, send: &SendStream) {
        self.remaining = self.remaining.saturating_sub(n);
        if self.remaining != 0 {
            return;
        }
        let near = Active::near(send.path_delays());
        self.set(near);
        self.remaining = if near {
            Active::RECHECK
        } else {
            Active::WARMUP
        };
    }
}

impl Drop for Participation {
    fn drop(&mut self) {
        self.set(false);
    }
}

pub(crate) struct Source {
    member: Participation,
    staged: Option<FirstSendCredit>,
}

pub(crate) fn pair(group: Arc<Group>, id: usize) -> (Source, Participation) {
    (
        Source {
            member: Participation::new(group.clone(), id, true),
            staged: None,
        },
        Participation::new(group, id, false),
    )
}

impl Source {
    /// Never wait for new TCP input with a large allocation or a live
    /// dispatch charge. The fallback stays cancel-safe on an idle read.
    pub(crate) async fn read(
        &mut self,
        input: &mut (impl AsyncRead + Unpin),
        buf: &mut BytesMut,
        capacity: &mut usize,
        send: &SendStream,
        may_prefetch: bool,
    ) -> io::Result<usize> {
        debug_assert!(self.staged.is_none() && buf.is_empty());
        if may_prefetch
            && self.member.joined
            && let Some(permit) = self.member.group.take(BLOCK, send).await?
        {
            let mut large = BytesMut::with_capacity(BLOCK);
            if let Some(result) = input.read_buf(&mut large).now_or_never() {
                let n = result?;
                if n >= MIN_CHARGE {
                    self.staged = Some(self.member.group.transfer(permit, n));
                }
                *buf = large;
                *capacity = BLOCK;
                return Ok(n);
            }
        }
        if buf.capacity() == 0 {
            *buf = BytesMut::with_capacity((*capacity).min(ORDINARY));
        }
        let pending = input.read_buf(buf);
        tokio::pin!(pending);
        if self.member.joined {
            match tokio::time::timeout(Duration::from_secs(1), pending.as_mut()).await {
                Ok(result) => return result,
                Err(_) => self.member.idle(),
            }
        }
        pending.await
    }

    pub(crate) fn sent(&mut self, n: usize, send: &SendStream) {
        self.member.sent(n, send);
    }

    /// Return None to use the existing ordinary path. An attempt blocked
    /// by QUIC holds neither permission while it waits for writability.
    pub(crate) async fn dispatch(
        &mut self,
        client: &Lifetime,
        writer: &mut Writer,
        send: &mut SendStream,
        chunk: &mut Bytes,
        allocation: usize,
    ) -> io::Result<Option<usize>> {
        if !self.member.joined || chunk.len() < MIN_CHARGE {
            return Ok(None);
        }
        loop {
            let mut credit = if let Some(first) = self.staged.take() {
                Some(first)
            } else if let Some(permit) = self.member.group.take(chunk.len(), send).await? {
                Some(self.member.group.transfer(permit, chunk.len()))
            } else {
                return Ok(None);
            };
            let mut blocked = false;
            let issued = poll_fn(|cx| {
                if blocked {
                    Stream::writer_waiting(Some(client), Some(writer), false);
                    return Poll::Ready(Ok::<_, io::Error>(None));
                }
                let result = writer.poll_dispatch(cx, send, chunk, allocation, &mut credit);
                Stream::writer_waiting(Some(client), Some(writer), result.is_pending());
                if result.is_pending() && !writer.waiting_for_credit() {
                    // The transport registered this waker. Re-enter the FIFO
                    // only after it has a reason to poll us again.
                    drop(credit.take());
                    blocked = true;
                }
                result.map(|r| r.map(Some))
            })
            .await?;
            if issued.is_some() {
                return Ok(issued);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use futures_util::poll;

    fn group_with_peers(group: &Arc<Group>, n: usize) -> Vec<(Source, Participation)> {
        (0..n)
            .map(|id| {
                let (mut source, mut reverse) = pair(group.clone(), id);
                source.member.set(true);
                reverse.received(Active::WARMUP);
                (source, reverse)
            })
            .collect()
    }

    #[test]
    fn small_configurations_keep_the_plain_upload_group() {
        let small = crate::UploadGroup::network_sources(ENTER - 1);
        assert!(small.new_route().is_none());
        let group = crate::UploadGroup::network_sources(ENTER);
        assert_eq!(group.new_route(), Some(0));
        assert_eq!(group.clone().new_route(), Some(1));
    }

    #[test]
    fn only_distinct_active_connections_count_in_each_direction() {
        let group = Arc::new(Group::default());
        let other = Group::default();
        let mut peers = group_with_peers(&group, ENTER - 1);
        let same = group_with_peers(&group, ENTER - 1);
        assert!(!group.active());
        let (mut upload, mut reply) = pair(group.clone(), ENTER);
        upload.member.set(true);
        reply.received(Active::WARMUP - 1);
        assert!(!group.active());
        reply.received(1);
        assert!(group.active());
        assert!(!other.active());
        drop(same);
        upload.member.idle();
        assert!(group.active());
        peers.truncate(LEAVE);
        assert!(!group.active());
        assert_eq!(group.slots.available_permits(), BUDGET);
    }

    #[tokio::test(start_paused = true)]
    async fn wait_for_the_whole_group_before_admitting_a_burst() {
        let group = Arc::new(Group::with_routes(ENTER + 1));
        let peers = group_with_peers(&group, ENTER);
        let same = group_with_peers(&group, ENTER);
        assert!(!group.active());
        let (mut source, mut reverse) = pair(group.clone(), ENTER);
        source.member.set(true);
        assert!(!group.active());
        reverse.received(Active::WARMUP);
        assert!(group.active());
        tokio::time::advance(Duration::from_secs(2)).await;
        let (mut other, _) = pair(group.clone(), 0);
        other.member.set(true);
        assert!(group.active());
        drop((same, peers, other));
        assert!(!group.active());
    }

    #[tokio::test(start_paused = true)]
    async fn a_late_route_keeps_the_ordinary_fifo_until_the_producers_drain() {
        let group = Arc::new(Group::with_routes(ENTER + 1));
        let mut peers = group_with_peers(&group, ENTER);
        tokio::time::advance(Duration::from_secs(1)).await;
        let (mut source, mut reverse) = pair(group.clone(), ENTER);
        source.member.set(true);
        reverse.received(Active::WARMUP);
        assert!(!group.active());
        assert!(group.wait(BLOCK as u32).await.is_none());
        assert_eq!(group.slots.available_permits(), BUDGET);
        drop((source, reverse));
        peers.truncate(LEAVE);
        let _again = group_with_peers(&group, ENTER + 1);
        assert!(group.active());
    }

    #[tokio::test(start_paused = true)]
    async fn a_partially_drained_group_needs_all_routes_again_after_leaving() {
        let routes = 100;
        let group = Arc::new(Group::with_routes(routes));
        let mut peers = group_with_peers(&group, routes);
        assert!(group.active());
        let credit = group.transfer(group.wait(BLOCK as u32).await.unwrap(), BLOCK);
        peers.truncate(LEAVE + 1);
        assert!(group.active());
        // Lose only the upload half of one route. Its download remains
        // open and the outstanding STREAM bytes are still accounted for.
        peers[0].0.member.idle();
        assert!(!group.active());
        assert!(group.wait(1).await.is_none());
        assert_eq!(group.slots.available_permits(), BUDGET - BLOCK);

        tokio::time::advance(Duration::from_secs(2)).await;
        let mut returning = group_with_peers(&group, routes - 1);
        // More than 100 streams, but only 99 distinct routes in each direction.
        assert!(!group.active());
        let (mut upload, mut download) = pair(group.clone(), routes - 1);
        upload.member.set(true);
        assert!(!group.active());
        download.received(Active::WARMUP);
        assert!(group.active());
        drop(credit);
        assert_eq!(group.slots.available_permits(), BUDGET);
        drop(peers);
        returning.truncate(LEAVE);
        assert!(group.active());
        drop(download);
        assert!(!group.active());
    }

    #[tokio::test(start_paused = true)]
    async fn staggered_upload_admission_counts_distinct_routes_and_a_full_second() {
        for (gap, expected) in [(999, true), (1000, false)] {
            let group = Arc::new(Group::with_routes(ENTER + 1));
            let _members = group_with_peers(&group, ENTER);
            tokio::time::advance(Duration::from_millis(900)).await;
            // Another stream on a live route must not refresh the clock.
            let (mut sibling, _) = pair(group.clone(), 0);
            sibling.member.set(true);
            tokio::time::advance(Duration::from_millis(gap - 900)).await;
            let (mut last, mut reply) = pair(group.clone(), ENTER);
            reply.received(Active::WARMUP);
            last.member.set(true);
            assert_eq!(group.active(), expected);
        }
    }

    #[tokio::test]
    async fn reservations_are_fifo_cancellable_and_return_exactly_once() {
        let group = Arc::new(Group::default());
        let _peers = group_with_peers(&group, ENTER);
        let held = group
            .slots
            .clone()
            .acquire_many_owned((BUDGET - 10) as u32)
            .await
            .unwrap();
        let second = {
            let mut first = Box::pin(group.wait(40));
            let mut second = Box::pin(group.wait(8));
            assert!(poll!(first.as_mut()).is_pending());
            assert!(poll!(second.as_mut()).is_pending());
            assert_eq!(group.slots.available_permits(), 0);
            drop(first);
            second.await.unwrap()
        };
        let mark = group.transfer(second, 5);
        assert_eq!(group.slots.available_permits(), 5);
        drop(mark);
        assert_eq!(group.slots.available_permits(), 10);
        drop(held);
        assert_eq!(group.slots.available_permits(), BUDGET);
    }

    #[tokio::test]
    async fn leaving_or_suspending_releases_waiters_not_outstanding_charges() {
        for suspend in [false, true] {
            let group = Arc::new(Group::default());
            let mut peers = group_with_peers(&group, ENTER);
            let held = group
                .slots
                .clone()
                .acquire_many_owned(BUDGET as u32)
                .await
                .unwrap();
            let lease = group.transfer(held, BUDGET);
            let mut request = Box::pin(group.wait(BLOCK as u32));
            assert!(poll!(request.as_mut()).is_pending());
            if suspend {
                group.suspend();
                let extra = group_with_peers(&group, ENTER + 1);
                assert!(!group.active());
                drop(extra);
            } else {
                peers.truncate(LEAVE);
            }
            assert!(request.await.is_none());
            assert_eq!(group.slots.available_permits(), 0);
            drop(peers);
            let _again = group_with_peers(&group, ENTER);
            assert!(group.active());
            drop(lease);
            assert_eq!(group.slots.available_permits(), BUDGET);
        }
    }
    #[cfg(feature = "server")]
    async fn network_pair() -> io::Result<(
        crate::Server,
        crate::Client,
        Stream,
        Stream,
        Arc<Group>,
        Arc<Semaphore>,
    )> {
        use crate::Request;
        let (_, config, server) =
            crate::credit::tests::loopback(512, crate::STREAM_RECEIVE_WINDOW)?;
        let group = crate::UploadGroup::network_sources(ENTER);
        let budget = group.payload_budget();
        let client = config.with_upload_group(group).connect().await?;
        let mut local = client.open_tcp_fast("127.0.0.1:8080").await?;
        let Request::Tcp(req) = server.accept().await? else {
            panic!("expected TCP")
        };
        let remote = req.accept().await?;
        poll_fn(|cx| local.recv.poll_confirm(cx)).await?;
        let group = local.credit.as_ref().unwrap().dispatch_group().unwrap();
        Ok((server, client, local, remote, group, budget))
    }

    #[cfg(feature = "server")]
    #[tokio::test]
    async fn pending_read_returns_the_charge_and_replies_can_skip_admission() -> io::Result<()> {
        use tokio::io::AsyncWriteExt;
        let (_server, _client, local, _remote, group, _pool) = network_pair().await?;
        let _peers = group_with_peers(&group, ENTER);
        let (mut source, _) = pair(group.clone(), ENTER + 1);
        source.member.set(true);
        let (mut app, mut reader) = tokio::io::duplex(128);
        let (mut buf, mut cap) = (BytesMut::new(), ORDINARY);
        {
            let mut work =
                Box::pin(source.read(&mut reader, &mut buf, &mut cap, &local.send, true));
            assert!(poll!(work.as_mut()).is_pending());
            assert_eq!(group.slots.available_permits(), BUDGET);
            app.write_all(b"first").await?;
            assert_eq!(work.await?, 5);
        }
        assert_eq!(&buf[..], b"first");
        assert_eq!(buf.capacity(), ORDINARY);
        buf.clear();
        let _held = group
            .slots
            .clone()
            .acquire_many_owned(BUDGET as u32)
            .await
            .unwrap();
        app.write_all(b"reply").await?;
        let result = tokio::time::timeout(
            Duration::from_millis(500),
            source.read(&mut reader, &mut buf, &mut cap, &local.send, false),
        )
        .await??;
        assert_eq!(result, 5);
        assert!(source.staged.is_none());
        assert_eq!(&buf[..], b"reply");
        Ok(())
    }

    #[cfg(feature = "server")]
    #[tokio::test]
    async fn a_remote_stop_interrupts_secondary_credit_without_touching_payload_credit()
    -> io::Result<()> {
        let (_server, _client, local, mut remote, group, pool) = network_pair().await?;
        let _peers = group_with_peers(&group, ENTER);
        let _held = group
            .slots
            .clone()
            .acquire_many_owned(BUDGET as u32)
            .await
            .unwrap();
        let n = pool.available_permits();
        let mut wait = Box::pin(group.take(BLOCK, &local.send));
        assert!(poll!(wait.as_mut()).is_pending());
        remote.recv.confirmed().stop(7u32.into()).unwrap();
        let error = tokio::time::timeout(Duration::from_secs(2), wait)
            .await?
            .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::ConnectionReset);
        assert_eq!(pool.available_permits(), n);
        Ok(())
    }

    #[cfg(feature = "server")]
    #[tokio::test]
    async fn cancelling_a_queued_dispatch_restores_both_allowances() -> io::Result<()> {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let (_server, _client, mut local, mut remote, group, pool) = network_pair().await?;
        let _peers = group_with_peers(&group, ENTER);
        let (mut source, _) = pair(group.clone(), ENTER + 1);
        source.member.set(true);
        let payload = vec![42; Active::WARMUP];
        local.write_all(&payload).await?;
        let mut got = vec![0; payload.len()];
        remote.read_exact(&mut got).await?;
        assert_eq!(got, payload);
        let held = tokio::time::timeout(
            Duration::from_secs(2),
            pool.clone().acquire_many_owned(32 * 1024 * 1024 - 1),
        )
        .await?
        .unwrap();
        let mut input = payload.as_slice();
        let (mut buf, mut cap) = (BytesMut::new(), ORDINARY);
        let n = source
            .read(&mut input, &mut buf, &mut cap, &local.send, true)
            .await?;
        assert_eq!(n, BLOCK);
        assert_eq!(group.slots.available_permits(), BUDGET - BLOCK);
        let mut chunk = buf.freeze();
        let ptr = chunk.as_ptr();
        {
            let mut issue = Box::pin(source.dispatch(
                local._client.as_deref().unwrap(),
                local.credit.as_mut().unwrap(),
                &mut local.send,
                &mut chunk,
                n,
            ));
            assert!(poll!(issue.as_mut()).is_pending());
            assert_eq!(pool.available_permits(), 0);
            assert_eq!(group.slots.available_permits(), BUDGET - BLOCK);
        }
        assert_eq!(group.slots.available_permits(), BUDGET);
        assert_eq!(chunk.len(), n);
        assert_eq!(chunk.as_ptr(), ptr);
        // Existing shared FIFO semantics survive cancellation until FIN.
        assert!(local.credit.as_ref().unwrap().waiting_for_credit());
        Stream::prepare_fin(&mut local.credit, local._client.as_deref());
        assert_eq!(pool.available_permits(), 1);
        drop(held);
        assert_eq!(pool.available_permits(), 32 * 1024 * 1024);
        Ok(())
    }
}
