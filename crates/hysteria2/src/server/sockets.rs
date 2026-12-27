//! Linux UDP receive queues behind a single QUIC endpoint.
//!
//! The kernel hashes the network tuple, which can change during migration.
//! Feeding all queues to the same endpoint keeps connection IDs, handshakes
//! and the peer limit global. The optional parallel intake has a fixed queue limit.
mod timing;
use crate::socket_buffer::configure;
use quinn::{
    AsyncUdpSocket, PreparedBatch as Prepared, Runtime, UdpPoller,
    udp::{RecvMeta, Transmit},
};
use socket2::{Domain, Protocol, Socket, Type};
use std::{
    io::{self, IoSliceMut},
    net::{SocketAddr, UdpSocket},
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    task::{Context, Poll},
};
use timing::{Batch, Totals, Wake};

type SocketRef = Arc<dyn AsyncUdpSocket>;

#[derive(Debug)]
struct Background(Option<tokio::runtime::Runtime>);

impl Background {
    fn new(name: &'static str, workers: usize) -> io::Result<Self> {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(workers)
            .thread_name(name)
            .enable_all()
            .build()?;
        Ok(Self(Some(runtime)))
    }

    fn handle(&self) -> &tokio::runtime::Handle {
        self.0.as_ref().unwrap().handle()
    }
}

impl Drop for Background {
    fn drop(&mut self) {
        // The last reference may be released inside a Tokio runtime.
        if let Some(runtime) = self.0.take() {
            runtime.shutdown_background();
        }
    }
}

/// One dispatch worker shared by listeners, plus two lazy reader workers
/// only for parallel intake. All queues of a listener share one endpoint.
pub struct UdpReceiver {
    dispatch: Background,
    readers: std::sync::OnceLock<io::Result<Arc<Background>>>,
}

impl UdpReceiver {
    pub fn new() -> io::Result<Self> {
        Ok(Self {
            dispatch: Background::new("hy2-rx", 1)?,
            readers: Default::default(),
        })
    }

    // One bounded pool for all parallel groups on this receiver. Never
    // queue a ready read behind the application's TLS/relay work.
    fn readers(&self) -> Result<&Arc<Background>, &io::Error> {
        self.readers
            .get_or_init(|| Background::new("hy2-read", 2).map(Arc::new))
            .as_ref()
    }

    pub(super) fn enter(&self) -> tokio::runtime::EnterGuard<'_> {
        self.dispatch.handle().enter()
    }
}

#[derive(Clone, Copy, Default)]
pub(super) struct Buffers {
    pub receive: Option<usize>,
    pub send: Option<usize>,
}

fn wrap(
    s: UdpSocket,
    runtime: &dyn Runtime,
    buffers: Buffers,
    queue: usize,
) -> io::Result<SocketRef> {
    let sock = socket2::SockRef::from(&s);
    configure(
        queue,
        "rx",
        buffers.receive,
        || sock.recv_buffer_size(),
        |n| sock.set_recv_buffer_size(n),
    );
    configure(
        queue,
        "tx",
        buffers.send,
        || sock.send_buffer_size(),
        |n| sock.set_send_buffer_size(n),
    );
    Ok(server_socket(runtime.wrap_udp_socket(s)?))
}

type ReadDelay = std::sync::Mutex<Option<Pin<Box<tokio::time::Sleep>>>>;

/// The same Linux listener receives datagrams from unrelated peers.
/// Apply the retry policy per descriptor, before ordinary and parallel
/// intake diverge. Client sockets keep their original error handling.
#[derive(Debug)]
struct ServerSocket {
    io: SocketRef,
    // Allocate a timer and take a lock only after a burst of soft errors.
    backoff: std::sync::OnceLock<ReadDelay>,
}

fn server_socket(io: SocketRef) -> SocketRef {
    Arc::new(ServerSocket {
        io,
        backoff: Default::default(),
    })
}

impl AsyncUdpSocket for ServerSocket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        self.io.clone().create_io_poller()
    }
    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.io.local_addr()
    }
    fn max_transmit_segments(&self) -> usize {
        self.io.max_transmit_segments()
    }
    fn max_receive_segments(&self) -> usize {
        self.io.max_receive_segments()
    }
    fn may_fragment(&self) -> bool {
        self.io.may_fragment()
    }
    fn try_send(&self, t: &Transmit<'_>) -> io::Result<()> {
        self.io.try_send(t)
    }
    fn poll_recv(
        &self,
        cx: &mut Context<'_>,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        use io::ErrorKind::{ConnectionRefused, ConnectionReset, Interrupted, WouldBlock};
        if let Some(wait) = self.backoff.get() {
            let mut slot = wait.lock().unwrap();
            if let Some(timer) = slot.as_mut() {
                std::task::ready!(timer.as_mut().poll(cx));
                *slot = None;
            }
        }
        // A refusal can describe an earlier datagram. Retry once for a
        // queued packet, then park only this descriptor on repeated errors.
        for _ in 0..2 {
            match self.io.poll_recv(cx, bufs, meta) {
                Poll::Ready(Err(e))
                    if matches!(
                        e.kind(),
                        ConnectionRefused | ConnectionReset | Interrupted | WouldBlock
                    ) => {}
                result => return result,
            }
        }
        let wait = self.backoff.get_or_init(Default::default);
        let mut timer = Box::pin(tokio::time::sleep(std::time::Duration::from_millis(2)));
        if timer.as_mut().poll(cx).is_pending() {
            *wait.lock().unwrap() = Some(timer);
        } else {
            cx.waker().wake_by_ref();
        }
        Poll::Pending
    }
}

/// A live, socket-independent view of one Linux listener.
#[derive(Clone, Debug)]
pub struct UdpIntake {
    sockets: usize,
    requested: bool,
    dedicated: bool,
    fallback: Option<&'static str>,
    active: Arc<AtomicUsize>,
    pub(super) tasks: tokio_util::task::TaskTracker,
    failure: Arc<std::sync::OnceLock<io::ErrorKind>>,
}

impl UdpIntake {
    fn select(count: usize, workers: Option<usize>, requested: bool) -> Self {
        let fallback = if !requested {
            None
        } else if !(2..=4).contains(&count) {
            Some("requires two to four sockets")
        } else {
            match workers {
                None => Some("requires a dedicated UDP receiver"),
                Some(0..=3) => Some("requires four runtime workers"),
                Some(_) => None,
            }
        };
        Self {
            sockets: count,
            dedicated: workers.is_some(),
            requested,
            fallback,
            active: Arc::default(),
            tasks: tokio_util::task::TaskTracker::new(),
            failure: Arc::default(),
        }
    }

    fn pool<'a>(&mut self, receiver: Option<&'a UdpReceiver>) -> Option<&'a Arc<Background>> {
        if !self.requested || self.fallback.is_some() {
            return None;
        }
        match receiver?.readers() {
            Ok(pool) => Some(pool),
            Err(error) => {
                tracing::warn!(kind=?error.kind(),"parallel UDP pool unavailable");
                self.fallback = Some("reader pool unavailable");
                None
            }
        }
    }

    /// First reader error. Normal cancellation during shutdown leaves this empty.
    pub fn failure(&self) -> Option<io::ErrorKind> {
        self.failure.get().copied()
    }

    pub fn sockets(&self) -> usize {
        self.sockets
    }
    pub fn dedicated(&self) -> bool {
        self.dedicated
    }
    pub fn requested(&self) -> bool {
        self.requested
    }
    pub fn fallback(&self) -> Option<&'static str> {
        self.fallback
    }
    /// Number of live reader tasks, including tasks scheduled but not yet polled.
    pub fn readers(&self) -> usize {
        self.active.load(Ordering::Acquire)
    }
}

struct Reader(Arc<AtomicUsize>);

impl Drop for Reader {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Release);
    }
}

pub(super) fn bind(
    addr: SocketAddr,
    count: usize,
    buffers: Buffers,
    runtime: &dyn Runtime,
    readers: Option<(usize, &UdpReceiver)>,
    requested: bool,
) -> io::Result<(SocketRef, UdpIntake)> {
    let single = || {
        let socket = wrap(UdpSocket::bind(addr)?, runtime, buffers, 0)?;
        tracing::info!(requested = count, sockets = 1, "Hysteria2 UDP listener");
        let mut mode = UdpIntake::select(1, readers.map(|r| r.0), requested);
        if requested && count > 1 {
            mode.fallback = Some("SO_REUSEPORT group unavailable");
        }
        Ok((socket, mode))
    };
    if count <= 1 {
        return single();
    }
    // Serialize the exclusive probe and group creation across engine instances.
    static BIND: std::sync::Mutex<()> = std::sync::Mutex::new(());
    let _guard = BIND.lock().unwrap();
    if addr.port() != 0 {
        drop(UdpSocket::bind(addr)?);
    }
    match group(addr, count, buffers, runtime, readers, requested) {
        Ok(v) => Ok(v),
        Err(e) if e.kind() == io::ErrorKind::AddrInUse => Err(e),
        Err(error) => {
            tracing::warn!(%error, "Hysteria2 UDP group unavailable, using one socket");
            single()
        }
    }
}

fn group(
    mut addr: SocketAddr,
    count: usize,
    buffers: Buffers,
    runtime: &dyn Runtime,
    readers: Option<(usize, &UdpReceiver)>,
    requested: bool,
) -> io::Result<(SocketRef, UdpIntake)> {
    // Register the descriptors on their own reactor. Readiness can now
    // be delivered while the endpoint lock is held for an Initial.
    let mut mode = UdpIntake::select(count, readers.map(|r| r.0), requested);
    let pool = mode.pool(readers.map(|r| r.1));
    let _io = pool.map(|r| r.handle().enter());
    let mut sockets = Vec::with_capacity(count);
    for queue in 0..count {
        let socket = Socket::new(Domain::for_address(addr), Type::DGRAM, Some(Protocol::UDP))?;
        socket.set_reuse_port(true)?;
        socket.bind(&addr.into())?;
        let socket = wrap(socket.into(), runtime, buffers, queue)?;
        addr = socket.local_addr()?;
        sockets.push(socket);
    }
    tracing::info!(requested = count, sockets = count, "Hysteria2 UDP listener");
    let intake = pool.and_then(|pool| {
        if sockets
            .iter()
            .any(|s| !(1..=64).contains(&s.max_receive_segments()))
        {
            mode.fallback = Some("unsupported GRO segment count");
            return None;
        }
        Some(Intake::new(&sockets, pool.handle(), &mode))
    });
    Ok((
        Arc::new(Group {
            intake,
            sockets,
            cursor: AtomicUsize::new(0),
            addr,
            _pool: pool.cloned(),
        }),
        mode,
    ))
}

#[derive(Debug)]
struct Group {
    intake: Option<Intake>,
    sockets: Vec<SocketRef>,
    cursor: AtomicUsize,
    addr: SocketAddr,
    // Keep only the reader reactor alive until after Intake cancels its
    // jobs. Holding the dispatcher here would create an endpoint cycle.
    _pool: Option<Arc<Background>>,
}

#[derive(Debug)]
struct Writable(Vec<Pin<Box<dyn UdpPoller>>>);

impl UdpPoller for Writable {
    fn poll_writable(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        for p in &mut self.0 {
            if let Poll::Ready(result) = p.as_mut().poll_writable(cx) {
                return Poll::Ready(result);
            }
        }
        Poll::Pending
    }
}

/// Only the UDP read and copy move to the reader pool. Completion
/// must wake the endpoint independently of space in the batch channel.
#[derive(Debug)]
struct Intake {
    queue: std::sync::Mutex<Queue>,
    #[cfg(test)]
    workers: Vec<tokio::task::AbortHandle>,
}

#[derive(Debug)]
struct Queue {
    batches: tokio::sync::mpsc::Receiver<Batch>,
    totals: Totals,
    jobs: tokio::task::JoinSet<io::Result<()>>,
    failure: Arc<std::sync::OnceLock<io::ErrorKind>>,
}

impl Intake {
    fn new(sockets: &[SocketRef], pool: &tokio::runtime::Handle, mode: &UdpIntake) -> Self {
        // One shared channel, plus at most one waiting batch per descriptor.
        let (send, batches) = tokio::sync::mpsc::channel(2 * sockets.len());
        let mut jobs = tokio::task::JoinSet::new();
        #[cfg(test)]
        let mut workers = Vec::new();
        for socket in sockets {
            // Own the guard before spawning so cancelling an unpolled task counts too.
            let reader = Reader(mode.active.clone());
            reader.0.fetch_add(1, Ordering::Relaxed);
            let task = read_batches(socket.clone(), send.clone(), reader);
            let _handle = jobs.spawn_on(mode.tasks.track_future(task), pool);
            #[cfg(test)]
            workers.push(_handle);
        }
        Self {
            queue: std::sync::Mutex::new(Queue {
                batches,
                totals: Totals::default(),
                jobs,
                failure: mode.failure.clone(),
            }),
            #[cfg(test)]
            workers,
        }
    }

    fn poll(&self, cx: &mut Context<'_>) -> Poll<io::Result<Prepared>> {
        let mut queue = self.queue.lock().unwrap();
        if let Some(&kind) = queue.failure.get() {
            return Poll::Ready(Err(kind.into()));
        }
        // JoinSet registers the owner's waker even when a sibling is
        // parked in poll_recv or send. Dropping the set aborts all jobs
        // without polling them again during intentional shutdown.
        if let Poll::Ready(result) = queue.jobs.poll_join_next(cx) {
            let error = match result {
                Some(Ok(Err(e))) => e,
                Some(Err(e)) if e.is_panic() => io::Error::other("UDP reader panicked"),
                _ => io::Error::new(io::ErrorKind::BrokenPipe, "UDP reader stopped"),
            };
            let _ = queue.failure.set(error.kind());
            queue.jobs.abort_all();
            queue.batches.close();
            return Poll::Ready(Err(error));
        }
        match queue.batches.poll_recv(cx) {
            Poll::Ready(Some(batch)) => {
                let capacity = queue.batches.max_capacity();
                queue.totals.record(&batch, capacity);
                Poll::Ready(Ok(batch.data))
            }
            // A sender may be dropped just before JoinSet publishes its
            // result. Preserve the actual error, including unwind.
            Poll::Ready(None) | Poll::Pending => Poll::Pending,
        }
    }
}

async fn read_batches(
    socket: SocketRef,
    tx: tokio::sync::mpsc::Sender<Batch>,
    _reader: Reader,
) -> io::Result<()> {
    const N: usize = quinn::udp::BATCH_SIZE;
    // Server::bind_with_limits always uses EndpointConfig::default.
    let unit = quinn::EndpointConfig::default().get_max_udp_payload_size() as usize;
    let stride = unit * socket.max_receive_segments();
    let mut data = vec![0u8; N * stride];
    let debug = tracing::enabled!(tracing::Level::DEBUG).then(Wake::new);
    let measure = tracing::enabled!(tracing::Level::INFO);
    let mut sequence = 0u32;
    loop {
        let mut meta = [RecvMeta::default(); N];
        let result = {
            let mut parts = data.chunks_exact_mut(stride);
            let mut io: [IoSliceMut<'_>; N] =
                std::array::from_fn(|_| IoSliceMut::new(parts.next().unwrap()));
            let mut pending = None;
            std::future::poll_fn(|cx| match &debug {
                Some(wake) => wake.poll(cx, &mut pending, |cx| {
                    socket.poll_recv(cx, &mut io, &mut meta)
                }),
                None => socket.poll_recv(cx, &mut io, &mut meta),
            })
            .await
        };
        let count = match result {
            Ok(0) => {
                tokio::task::yield_now().await;
                continue;
            }
            Ok(n) => n,
            Err(err) => return Err(err),
        };
        let sampled = (measure && sequence.is_multiple_of(32)).then(std::time::Instant::now);
        sequence = sequence.wrapping_add(1);
        if count > N
            || meta[..count]
                .iter()
                .any(|m| m.len > stride || (m.len > 0 && m.stride == 0))
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid UDP batch",
            ));
        }
        let batch = meta
            .into_iter()
            .zip(data.chunks_exact(stride))
            .take(count)
            .map(|(m, bytes)| (m, bytes::BytesMut::from(&bytes[..m.len])))
            .collect();
        let Ok(permit) = tx.reserve().await else {
            return Ok(());
        };
        let depth = tx.max_capacity() - tx.capacity();
        permit.send(Batch {
            data: batch,
            sample: sampled.map(|t| (t, std::time::Instant::now())),
            depth,
        });
    }
}

impl AsyncUdpSocket for Group {
    fn poll_prepared(&self, cx: &mut Context<'_>) -> Option<Poll<io::Result<Prepared>>> {
        self.intake.as_ref().map(|q| q.poll(cx))
    }

    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        Box::pin(Writable(
            self.sockets
                .iter()
                .map(|s| s.clone().create_io_poller())
                .collect(),
        ))
    }
    fn local_addr(&self) -> io::Result<SocketAddr> {
        Ok(self.addr)
    }
    fn max_transmit_segments(&self) -> usize {
        self.sockets
            .iter()
            .map(|s| s.max_transmit_segments())
            .min()
            .unwrap_or(1)
    }
    fn max_receive_segments(&self) -> usize {
        self.sockets
            .iter()
            .map(|s| s.max_receive_segments())
            .max()
            .unwrap_or(1)
    }
    fn may_fragment(&self) -> bool {
        self.sockets.iter().any(|s| s.may_fragment())
    }
    fn try_send(&self, t: &Transmit<'_>) -> io::Result<()> {
        // Prefer a stable transmit socket. Only wait if all sockets blocked.
        let start = usize::from(t.destination.port()) % self.sockets.len();
        for s in self.sockets[start..].iter().chain(&self.sockets[..start]) {
            match s.try_send(t) {
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
                r => return r,
            }
        }
        Err(io::ErrorKind::WouldBlock.into())
    }
    fn poll_recv(
        &self,
        cx: &mut Context<'_>,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        let start = self.cursor.load(Ordering::Relaxed);
        for i in (start..self.sockets.len()).chain(0..start) {
            if let Poll::Ready(result) = self.sockets[i].poll_recv(cx, bufs, meta) {
                self.cursor
                    .store((i + 1) % self.sockets.len(), Ordering::Relaxed);
                return Poll::Ready(result);
            }
        }
        Poll::Pending
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{future::poll_fn, time::Duration};
    use tokio::time::timeout;

    #[test]
    fn gso_retry_wraps_once_and_stops_at_success_or_permanent_error() {
        use std::sync::Mutex;

        #[derive(Debug)]
        struct Mock {
            index: usize,
            attempts: Arc<Mutex<Vec<usize>>>,
            result: Option<io::ErrorKind>,
        }
        impl AsyncUdpSocket for Mock {
            fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
                unreachable!()
            }
            fn try_send(&self, t: &Transmit<'_>) -> io::Result<()> {
                self.attempts.lock().unwrap().push(self.index);
                assert_eq!(t.destination.port(), 4433);
                assert_eq!(t.segment_size, Some(1200));
                assert_eq!(t.contents, &[0x51; 2407]);
                self.result.map_or(Ok(()), |err| Err(err.into()))
            }
            fn poll_recv(
                &self,
                _: &mut Context<'_>,
                _: &mut [IoSliceMut<'_>],
                _: &mut [RecvMeta],
            ) -> Poll<io::Result<usize>> {
                Poll::Pending
            }
            fn local_addr(&self) -> io::Result<SocketAddr> {
                Ok(([127, 0, 0, 1], 4430).into())
            }
            fn max_transmit_segments(&self) -> usize {
                16
            }
        }

        // Port 4433 chooses index 2 first. The last UDP segment is short.
        let tx = Transmit {
            destination: ([127, 0, 0, 1], 4433).into(),
            contents: &[0x51; 2407],
            ecn: None,
            segment_size: Some(1200),
            src_ip: None,
        };
        let block = Some(io::ErrorKind::WouldBlock);
        let fail = Some(io::ErrorKind::PermissionDenied);
        for (answers, expected, error) in [
            ([None, None, block], &[2, 0][..], None),
            ([block, None, block], &[2, 0, 1][..], None),
            ([fail, None, block], &[2, 0][..], fail),
            ([block; 3], &[2, 0, 1][..], block),
            ([block, block, None], &[2][..], None),
        ] {
            let attempts = Arc::new(Mutex::new(Vec::new()));
            let group = Group {
                addr: ([127, 0, 0, 1], 4430).into(),
                cursor: AtomicUsize::new(0),
                intake: None,
                _pool: None,
                sockets: answers
                    .into_iter()
                    .enumerate()
                    .map(|(index, result)| {
                        Arc::new(Mock {
                            index,
                            result,
                            attempts: attempts.clone(),
                        }) as SocketRef
                    })
                    .collect(),
            };
            assert_eq!(group.try_send(&tx).err().map(|e| e.kind()), error);
            assert_eq!(*attempts.lock().unwrap(), expected);
        }
    }

    #[test]
    fn explicit_requests_can_shrink_inherited_buffers_and_set_failures_are_nonfatal() {
        use std::cell::Cell;
        let size = Cell::new(32 * 1024 * 1024);
        configure(
            0,
            "rx",
            None,
            || Ok(size.get()),
            |_| panic!("larger default must survive"),
        );
        configure(
            0,
            "rx",
            Some(65536),
            || Ok(size.get()),
            |requested| {
                size.set(requested * 2);
                Ok(())
            },
        );
        assert_eq!(size.get(), 131072);
        let attempts = Cell::new(0);
        configure(
            1,
            "tx",
            None,
            || Ok(size.get()),
            |request| {
                attempts.set(attempts.get() + 1);
                assert_eq!(request, 256 * 1024);
                Err(io::ErrorKind::PermissionDenied.into())
            },
        );
        assert_eq!(attempts.get(), 1);
        assert_eq!(size.get(), 131072);
    }

    #[tokio::test]
    async fn runtime_keeps_explicit_rx_and_tx_on_the_real_socket() -> io::Result<()> {
        let runtime = quinn::default_runtime().unwrap();
        let udp = UdpSocket::bind("127.0.0.1:0")?;
        let probe = udp.try_clone()?;
        let actual = socket2::SockRef::from(&probe);
        // Compare with direct requests under the same kernel limits, including
        // environments where the operating system clamps one of the values.
        let other = UdpSocket::bind("127.0.0.1:0")?;
        let expected = socket2::SockRef::from(&other);
        expected.set_recv_buffer_size(65536)?;
        expected.set_send_buffer_size(32768)?;
        let endpoint = wrap(
            udp,
            runtime.as_ref(),
            Buffers {
                receive: Some(65536),
                send: Some(32768),
            },
            0,
        )?;
        assert_eq!(actual.recv_buffer_size()?, expected.recv_buffer_size()?);
        assert_eq!(actual.send_buffer_size()?, expected.send_buffer_size()?);
        assert_eq!(endpoint.local_addr()?, probe.local_addr()?);
        Ok(())
    }

    #[tokio::test]
    async fn partially_open_group_falls_back_to_one_usable_socket() -> io::Result<()> {
        #[derive(Debug, Default)]
        struct FailSecond(AtomicUsize);

        impl Runtime for FailSecond {
            fn new_timer(&self, at: std::time::Instant) -> Pin<Box<dyn quinn::AsyncTimer>> {
                quinn::TokioRuntime.new_timer(at)
            }

            fn spawn(&self, task: Pin<Box<dyn std::future::Future<Output = ()> + Send>>) {
                quinn::TokioRuntime.spawn(task);
            }

            fn wrap_udp_socket(&self, socket: UdpSocket) -> io::Result<SocketRef> {
                if self.0.fetch_add(1, Ordering::Relaxed) == 1 {
                    return Err(io::ErrorKind::OutOfMemory.into());
                }
                quinn::TokioRuntime.wrap_udp_socket(socket)
            }
        }

        for (count, parallel) in [(6, false), (4, true)] {
            let runtime = FailSecond::default();
            let receiver = UdpReceiver::new()?;
            let local = UdpSocket::bind("127.0.0.1:0")?.local_addr()?;
            let (socket, mode) = bind(
                local,
                count,
                Buffers::default(),
                &runtime,
                Some((6, &receiver)),
                parallel,
            )?;
            assert_eq!(runtime.0.load(Ordering::Relaxed), 3);
            assert_eq!(
                (mode.sockets(), mode.dedicated(), mode.readers()),
                (1, true, 0)
            );
            assert_eq!(
                mode.fallback(),
                parallel.then_some("SO_REUSEPORT group unavailable")
            );
            let peer = UdpSocket::bind("127.0.0.1:0")?;
            peer.send_to(b"ok", local)?;
            let mut data = [0; 8];
            let mut meta = [RecvMeta::default()];
            timeout(
                Duration::from_secs(2),
                poll_fn(|cx| socket.poll_recv(cx, &mut [IoSliceMut::new(&mut data)], &mut meta)),
            )
            .await??;
            assert_eq!(&data[..meta[0].len], b"ok");
            drop(socket);
            drop(UdpSocket::bind(local)?);
        }
        Ok(())
    }

    #[tokio::test]
    async fn port_zero_shares_one_address_and_releases_the_whole_group() {
        let runtime = quinn::default_runtime().unwrap();
        for loopback in ["127.0.0.1:0", "[::1]:0"] {
            let addr = loopback.parse().unwrap();
            let (socket, _) =
                group(addr, 3, Buffers::default(), runtime.as_ref(), None, false).unwrap();
            let local = socket.local_addr().unwrap();
            assert_ne!(local.port(), 0);
            assert_eq!(local.ip(), addr.ip());
            assert_eq!(
                bind(local, 2, Buffers::default(), runtime.as_ref(), None, false)
                    .unwrap_err()
                    .kind(),
                io::ErrorKind::AddrInUse
            );
            assert!(UdpSocket::bind(local).is_err());
            timeout(Duration::from_secs(3), async {
                let mut peers = Vec::new();
                for id in 0..24 {
                    let peer = tokio::net::UdpSocket::bind(addr).await.unwrap();
                    peer.send_to(&[id], local).await.unwrap();
                    peers.push(peer);
                }
                let mut ready = socket.clone().create_io_poller();
                for _ in &peers {
                    let mut data = [0; 8];
                    let mut meta = [RecvMeta::default()];
                    let count = poll_fn(|cx| {
                        socket.poll_recv(cx, &mut [IoSliceMut::new(&mut data)], &mut meta)
                    })
                    .await
                    .unwrap();
                    assert_eq!((count, meta[0].len), (1, 1));
                    let tx = Transmit {
                        destination: meta[0].addr,
                        contents: &data[..1],
                        ecn: None,
                        segment_size: None,
                        src_ip: None,
                    };
                    loop {
                        poll_fn(|cx| ready.as_mut().poll_writable(cx))
                            .await
                            .unwrap();
                        match socket.try_send(&tx) {
                            Err(e) if e.kind() == io::ErrorKind::WouldBlock => continue,
                            result => break result.unwrap(),
                        }
                    }
                }
                for (id, peer) in peers.into_iter().enumerate() {
                    let mut data = [0; 8];
                    assert_eq!(peer.recv_from(&mut data).await.unwrap(), (1, local));
                    assert_eq!(usize::from(data[0]), id);
                }
            })
            .await
            .unwrap();
            drop(socket);
            drop(UdpSocket::bind(local).unwrap());
        }
    }
}

#[cfg(test)]
mod intake_tests;
