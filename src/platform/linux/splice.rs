use crate::config::OutboundKind;
use crate::{
    engine::{Flow, IoStream},
    meter::Meter,
    sniff::Replay,
};
use socket2::SockRef;
use std::{
    io,
    net::Shutdown,
    os::fd::{AsRawFd, FromRawFd, OwnedFd},
    pin::Pin,
    sync::OnceLock,
    task::{Context, Poll},
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, Interest, ReadBuf},
    net::TcpStream,
    sync::{Semaphore, SemaphorePermit},
};
use xray_transport::RawRead;

const CHUNK: usize = 256 * 1024;
#[cfg(feature = "vless-inbound")]
const SERVER_TLS_RELAY: usize = 128 * 1024;
// One permit counts one pipe. Ordinary relays still use at
// least two, keeping their original cap of 32.
static RELAYS: Semaphore = Semaphore::const_new(96);
// The global semaphore already accounts for all process-local pipes.
// Extra one-way slots help most when very few large transfers go the
// opposite way. Under pressure step down at the next empty pipe.
use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};
static WRITERS: AtomicUsize = AtomicUsize::new(0);
// Lab only: default to the original strategy. The measurement client is
// the unmodified binary. Never consult the environment inside a relay.
static LOAN: OnceLock<bool> = OnceLock::new();
pub(crate) fn init_strategy() {
    LOAN.get_or_init(|| {
        let enabled = std::env::var_os("LAB_LOAN").is_some_and(|v| v == "1");
        eprintln!("LAB_STRATEGY loan={}", u8::from(enabled));
        enabled
    });
}
const MINIMUM: usize = 256 * 1024;
struct WriterActivity<'a> {
    counter: &'a AtomicUsize,
    seen: usize,
}
impl<'a> WriterActivity<'a> {
    fn new(counter: &'a AtomicUsize) -> Self {
        Self { counter, seen: 0 }
    }
    fn accepted(&mut self, n: usize) {
        if self.seen >= MINIMUM {
            return;
        }
        self.seen = self.seen.saturating_add(n);
        if self.seen >= MINIMUM {
            self.counter.fetch_add(1, Relaxed);
        }
    }
}
impl Drop for WriterActivity<'_> {
    fn drop(&mut self) {
        if self.seen >= MINIMUM {
            self.counter.fetch_sub(1, Relaxed);
        }
    }
}
fn should_defer(writers: usize, used: usize, cap: usize, new: bool) -> bool {
    writers >= 32 && (used > cap || new && used == cap)
}
fn under_pressure(new: bool) -> bool {
    let writers = WRITERS.load(Relaxed);
    writers >= 32 && should_defer(writers, 96 - RELAYS.available_permits(), 32, new)
}

struct Pipe {
    read: OwnedFd,
    write: OwnedFd,
}

impl Pipe {
    fn new() -> io::Result<Self> {
        let mut fds = [-1; 2];
        // On success pipe2 initializes two owned, nonblocking descriptors.
        check(unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_NONBLOCK | libc::O_CLOEXEC) } as _)?;
        let [read, write] = fds.map(|fd| unsafe { OwnedFd::from_raw_fd(fd) });
        // The number of active pipes is limited by RELAYS. The default
        // capacity remains usable when Linux denies a larger pipe.
        unsafe { libc::fcntl(write.as_raw_fd(), libc::F_SETPIPE_SZ, CHUNK as libc::c_int) };
        Ok(Self { read, write })
    }

    fn read_pending(&self, buf: &mut [u8]) -> io::Result<usize> {
        // The pipe already holds the pending bytes, with a single reader.
        check(unsafe { libc::read(self.read.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len()) })
    }
}

fn check(result: libc::ssize_t) -> io::Result<usize> {
    if result < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(result as usize)
    }
}

fn splice(from: &impl AsRawFd, to: &impl AsRawFd, len: usize) -> io::Result<usize> {
    // Both endpoints are nonblocking sockets or an owned nonblocking pipe.
    // Null offsets select stream semantics.
    check(unsafe {
        libc::splice(
            from.as_raw_fd(),
            std::ptr::null_mut(),
            to.as_raw_fd(),
            std::ptr::null_mut(),
            len,
            libc::SPLICE_F_NONBLOCK,
        )
    })
}

fn unavailable(e: &io::Error) -> bool {
    matches!(
        e.raw_os_error(),
        Some(libc::EINVAL | libc::ENOSYS | libc::EPERM | libc::EOPNOTSUPP)
    )
}

async fn write(dst: &TcpStream, mut data: &[u8], count: impl Fn(usize)) -> io::Result<()> {
    while !data.is_empty() {
        dst.writable().await?;
        let n = match dst.try_write(data) {
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => continue,
            result => result?,
        };
        if n == 0 {
            return Err(io::ErrorKind::WriteZero.into());
        }
        count(n);
        data = &data[n..];
    }
    Ok(())
}

async fn buffered(src: &TcpStream, dst: &TcpStream, count: impl Fn(usize)) -> io::Result<()> {
    let mut buf = vec![0; 8192];
    loop {
        src.readable().await?;
        // Unlike async_io in the splice path, readiness plus try_read
        // and try_write need not yield while both sockets stay ready.
        // Share this worker with the reverse relay and new connections.
        tokio::task::consume_budget().await;
        let n = match src.try_read(&mut buf) {
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => continue,
            result => result?,
        };
        if n == 0 {
            return SockRef::from(dst).shutdown(Shutdown::Write);
        }
        write(dst, &buf[..n], &count).await?;
    }
}

enum SpliceEnd {
    Eof,
    Buffered,
}

async fn copy(
    src: &TcpStream,
    dst: &TcpStream,
    pipe: Pipe,
    count: impl Fn(usize),
) -> io::Result<()> {
    match splice_stream(src, dst, pipe, &count, || false).await? {
        SpliceEnd::Eof => Ok(()),
        SpliceEnd::Buffered => buffered(src, dst, count).await,
    }
}

async fn splice_stream(
    src: &TcpStream,
    dst: &TcpStream,
    pipe: Pipe,
    count: impl Fn(usize),
    demote: impl Fn() -> bool,
) -> io::Result<SpliceEnd> {
    loop {
        // Only here is the pipe empty. A handoff while data is
        // pending would lose the tail of a partially written batch.
        if demote() {
            return Ok(SpliceEnd::Buffered);
        }
        let pending = match src
            .async_io(Interest::READABLE, || splice(src, &pipe.write, CHUNK))
            .await
        {
            Ok(0) => {
                SockRef::from(dst).shutdown(Shutdown::Write)?;
                return Ok(SpliceEnd::Eof);
            }
            Ok(n) => n,
            Err(e) if unavailable(&e) => return Ok(SpliceEnd::Buffered),
            Err(e) => return Err(e),
        };
        if !drain(&pipe, dst, pending, &count).await? {
            return Ok(SpliceEnd::Buffered);
        }
    }
}

#[cfg(test)]
thread_local! { static DRAIN_TEST: std::cell::Cell<u8> = const { std::cell::Cell::new(0) }; }

// Return true only after an uninterrupted splice drained every byte.
async fn drain(
    pipe: &Pipe,
    dst: &TcpStream,
    mut pending: usize,
    count: &impl Fn(usize),
) -> io::Result<bool> {
    while pending != 0 {
        match dst
            .async_io(Interest::WRITABLE, || {
                #[cfg(test)]
                match DRAIN_TEST.get() {
                    1 => {
                        let n = splice(&pipe.read, dst, pending.min(7))?;
                        assert_eq!(n, 7);
                        DRAIN_TEST.set(2);
                        return Ok(n);
                    }
                    2 => {
                        DRAIN_TEST.set(3);
                        return Err(io::Error::from_raw_os_error(libc::EINVAL));
                    }
                    _ => {}
                }
                splice(&pipe.read, dst, pending)
            })
            .await
        {
            Ok(0) => return Err(io::ErrorKind::WriteZero.into()),
            Ok(n) => {
                count(n);
                pending -= n;
            }
            Err(e) if unavailable(&e) => {
                let mut buf = vec![0; pending.min(8192)];
                while pending != 0 {
                    let limit = pending.min(buf.len());
                    let n = pipe.read_pending(&mut buf[..limit])?;
                    if n == 0 {
                        return Err(io::ErrorKind::UnexpectedEof.into());
                    }
                    write(dst, &buf[..n], count).await?;
                    pending -= n;
                }
                return Ok(false);
            }
            Err(e) => return Err(e),
        }
    }
    Ok(true)
}

// Only empty pipes may be reused. A pending transfer owns its pipe exclusively;
// cancellation, EOF and errors simply close it. Keep the existing pipe permit
// attached to both fds, including during idle time between bursts.
#[derive(Default)]
struct Spares {
    empty: std::sync::Mutex<Vec<(SemaphorePermit<'static>, Pipe)>>,
    borrowers: AtomicUsize,
    #[cfg(test)]
    preserve_high_water: std::sync::atomic::AtomicBool,
}

// Do not let a single waiting relay retain the entire high-water mark
// of a burst. In-flight pipes never enter this list. Each borrowing
// future owns exactly one guard, including on cancellation and error.
struct Borrower<'a>(&'a Spares);

impl<'a> Borrower<'a> {
    fn new(bank: &'a Spares) -> Self {
        bank.borrowers.fetch_add(1, Relaxed);
        Self(bank)
    }
}
impl Drop for Borrower<'_> {
    fn drop(&mut self) {
        let bank = self.0;
        let remaining = bank.borrowers.fetch_sub(1, Relaxed) - 1;
        #[cfg(test)]
        if bank.preserve_high_water.load(Relaxed) {
            return;
        }
        // The last strong reference frees the rest. The minimum of one
        // also lets a live observer lend an empty pipe to the next task.
        let mut idle = bank.empty.lock().unwrap();
        let limit = remaining.max(1);
        if idle.len() > limit {
            let removed = idle.split_off(limit);
            drop(idle);
            drop(removed);
        }
    }
}

impl Spares {
    fn recycle(&self, pair: (SemaphorePermit<'static>, Pipe)) {
        // A borrower might finish draining after someone else trimmed
        // the bank. Recheck under the same lock as the membership drop.
        let mut idle = self.empty.lock().unwrap();
        #[cfg(test)]
        if self.preserve_high_water.load(Relaxed) {
            idle.push(pair);
            return;
        }
        if idle.len() < self.borrowers.load(Relaxed) {
            idle.push(pair);
        }
        // Unused descriptors and their permit drop outside the lock.
    }
    fn active() -> std::sync::Arc<Self> {
        use std::sync::{Arc, Mutex, Weak};
        static CURRENT: Mutex<Weak<Spares>> = Mutex::new(Weak::new());
        let mut current = CURRENT.lock().unwrap();
        if let Some(bank) = current.upgrade() {
            return bank;
        }
        let bank = Arc::new(Self::default());
        *current = Arc::downgrade(&bank);
        bank
    }
}

async fn share_ready(
    src: &TcpStream,
    dst: &TcpStream,
    count: impl Fn(usize),
    bank: std::sync::Arc<Spares>,
) -> io::Result<()> {
    let member = Borrower::new(&bank);
    loop {
        src.readable().await?;
        tokio::task::consume_budget().await;
        let idle = bank.empty.lock().unwrap().pop();
        let Some((permit, pipe)) = idle.or_else(vision_splice) else {
            break;
        };
        let pending = match src.try_io(Interest::READABLE, || splice(src, &pipe.write, CHUNK)) {
            Ok(0) => return SockRef::from(dst).shutdown(Shutdown::Write),
            Ok(n) => n,
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => 0,
            Err(e) if unavailable(&e) => break,
            Err(e) => return Err(e),
        };
        if !drain(&pipe, dst, pending, &count).await? {
            break;
        }
        bank.recycle((permit, pipe));
    }
    drop(member);
    drop(bank);
    tracing::debug!("Vision buffered raw");
    buffered(src, dst, count).await
}

fn permit(count: u32) -> Option<SemaphorePermit<'static>> {
    // Splice has no MSG_NOSIGNAL equivalent. Respect an embedding process's
    // SIGPIPE disposition by using the existing socket copy path in that case.
    let mut sigpipe: libc::sigaction = unsafe { std::mem::zeroed() };
    if unsafe { libc::sigaction(libc::SIGPIPE, std::ptr::null(), &mut sigpipe) } < 0
        || sigpipe.sa_sigaction != libc::SIG_IGN
    {
        return None;
    }
    RELAYS.try_acquire_many(count).ok()
}

// Leave space for new connections and control-plane descriptors. Linux
// returns the lowest free numbers; this is a pressure check, not a reservation.
fn vision_fd_room(highest: libc::c_int, soft: libc::rlim_t) -> bool {
    const HEADROOM: libc::rlim_t = 192;
    (highest as libc::rlim_t).saturating_add(HEADROOM) < soft
}
fn fd_ceiling() -> Option<libc::rlim_t> {
    let mut limit = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // getrlimit fills a caller-owned rlimit and does not change it.
    if unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut limit) } == 0 {
        Some(limit.rlim_cur)
    } else {
        None
    }
}

// Do not reserve a slot for a stream which may stay in TLS forever.
fn vision_splice() -> Option<(SemaphorePermit<'static>, Pipe)> {
    if under_pressure(true) {
        return None;
    }
    let soft = fd_ceiling()?;
    // Below 1024 retain the original limit of 32 concurrent relays.
    let slot = permit(if soft >= 1024 { 1 } else { 3 })?;
    let pipe = Pipe::new().ok()?;
    let highest = pipe.read.as_raw_fd().max(pipe.write.as_raw_fd());
    vision_fd_room(highest, soft).then_some((slot, pipe))
}

pub(crate) async fn try_relay(
    flow: &Flow,
    incoming: &mut dyn IoStream,
    outgoing: &mut dyn IoStream,
) -> Option<io::Result<()>> {
    use std::any::Any;

    let meter = (outgoing as &mut dyn Any).downcast_mut::<Meter>()?;
    let input = &*incoming as &dyn Any;
    let near = input.downcast_ref::<TcpStream>().or_else(|| {
        input
            .downcast_ref::<Replay<TcpStream>>()
            .and_then(Replay::plain_socket)
    });
    let outbound = flow.out()?;
    match outbound.kind {
        OutboundKind::Vless if !outbound.vision() => {
            let client = (&mut *meter.stream as &mut dyn Any)
                .downcast_mut::<crate::vless::ClientStream<TcpStream>>()?;
            relay_plain(flow, near?, client).await
        }
        OutboundKind::Vless => relay_vision(flow, near?, meter).await,
        OutboundKind::Direct => {
            let far = (&*meter.stream as &dyn Any).downcast_ref::<TcpStream>()?;
            #[cfg(feature = "vless-inbound")]
            if near.is_none() {
                return relay_server_vision(flow, far, incoming).await;
            }
            relay(flow, near?, far).await
        }
        _ => None,
    }
}

async fn relay(flow: &Flow, near: &TcpStream, far: &TcpStream) -> Option<io::Result<()>> {
    let _slot = permit(3)?;
    let up = Pipe::new().ok()?;
    let down = Pipe::new().ok()?;
    Some(
        tokio::try_join!(
            copy(near, far, up, |n| flow.sent(n)),
            copy(far, near, down, |n| flow.received(n)),
        )
        .map(|_| ()),
    )
}

async fn relay_plain(
    flow: &Flow,
    near: &TcpStream,
    client: &mut crate::vless::ClientStream<TcpStream>,
) -> Option<io::Result<()>> {
    // All fallible setup precedes the first read or write. The ordinary
    // ClientStream relay can still take over when a pipe is unavailable.
    let _slot = permit(3)?;
    let up = Pipe::new().ok()?;
    let down = Pipe::new().ok()?;
    let (writer, confirmed) = client.split_plain();
    let download = async {
        let reader = confirmed.await?;
        copy(reader.as_ref(), near, down, |n| flow.received(n)).await
    };
    Some(tokio::try_join!(copy(near, writer.as_ref(), up, |n| flow.sent(n)), download).map(|_| ()))
}

enum VisionPath {
    Raw(TcpStream),
    Buffered,
}

struct VisionReadGate<'a, T: ?Sized> {
    stream: &'a mut T,
    socket: &'a OnceLock<VisionPath>,
    probe: Option<fn(&mut T) -> RawRead<'_>>,
}

impl<T: AsyncRead + Unpin + ?Sized> AsyncRead for VisionReadGate<'_, T> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if let Some(probe) = self.probe
            && buf.remaining() != 0
        {
            match probe(self.stream) {
                RawRead::Socket(socket) => {
                    // The write half still uses Vision. Give the read half its own
                    // readiness registration after Vision drains its buffered bytes.
                    let socket = SockRef::from(socket)
                        .try_clone()
                        .and_then(|socket| TcpStream::from_std(socket.into()));
                    self.probe = None;
                    if let Ok(socket) = socket {
                        let _ = self.socket.set(VisionPath::Raw(socket));
                        // The download loop checks the socket before treating
                        // an empty read as EOF.
                        return Poll::Ready(Ok(()));
                    }
                    // dup/registration failed. Vision can still read raw
                    // bytes on its original socket without restarting.
                    tracing::debug!("Vision buffered raw (socket clone unavailable)");
                    let _ = self.socket.set(VisionPath::Buffered);
                }
                RawRead::Never => {
                    tracing::debug!("Vision buffered relay");
                    self.probe = None;
                    let _ = self.socket.set(VisionPath::Buffered);
                }
                RawRead::NotYet => {}
            }
        }
        Pin::new(&mut *self.stream).poll_read(cx, buf)
    }
}

impl<T: AsyncWrite + Unpin + ?Sized> AsyncWrite for VisionReadGate<'_, T> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut *self.stream).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut *self.stream).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut *self.stream).poll_shutdown(cx)
    }
}

// A stream read can contain a complete TLS 1.3 record followed by a partial
// one. Give Vision the complete record separately so it can decide whether to
// switch modes. Never delay the rest of the read or parse across socket reads.
fn application_record(bytes: &[u8]) -> Option<usize> {
    let [23, 3, 3, hi, lo, rest @ ..] = bytes else {
        return None;
    };
    let len = usize::from(u16::from_be_bytes([*hi, *lo]));
    // At least the inner content type and a 16-byte tag for the usual
    // TLS 1.3 AEAD suites. RFC 8446 section 5.2 bounds the ciphertext.
    if !(17..=(1 << 14) + 256).contains(&len) {
        return None;
    }
    let tail = rest.get(len..)?;
    tail.starts_with(&[23, 3, 3][..tail.len().min(3)])
        .then_some(5 + len)
}

#[cfg(any(feature = "vless-inbound", test))]
fn same_host(local: std::net::SocketAddr, remote: std::net::SocketAddr) -> bool {
    let a = local.ip().to_canonical();
    let b = remote.ip().to_canonical();
    if a.is_loopback() && b.is_loopback() {
        return true;
    }
    if a != b {
        return false;
    }
    match (local, remote) {
        (std::net::SocketAddr::V6(a), std::net::SocketAddr::V6(b)) => a.scope_id() == b.scope_id(),
        _ => true,
    }
}

#[cfg(feature = "vless-inbound")]
fn tune_local_origin(origin: &TcpStream) {
    // A fast local producer can queue several MiB ahead of the relay.
    // Explicit SO_RCVBUF disables receive autotuning, so leave network
    // connections and sockets with unknown endpoints entirely alone.
    if let (Ok(local), Ok(peer)) = (origin.local_addr(), origin.peer_addr())
        && same_host(local, peer)
    {
        let _ = SockRef::from(origin).set_recv_buffer_size(64 * 1024);
    }
}

// Offer a small amount of extra space only after a local bulk producer
// repeatedly leaves tiny tails directly behind full reads. Never wait for
// more input and never change framing or the decision to enter Direct.
struct ReadRoom {
    warm: usize,
    active: bool,
    eligible: bool,
    remaining: u8,
    useful: u8,
    last_full: bool,
}
impl ReadRoom {
    const BASE: usize = 32 * 1024;
    const EXTRA: usize = 256;
    const SAMPLE: u8 = 64;
    const REPEATED: u8 = 8;
    fn new(base: usize) -> Self {
        Self {
            warm: 1024 * 1024,
            active: false,
            eligible: base == Self::BASE,
            remaining: Self::SAMPLE,
            useful: 0,
            last_full: false,
        }
    }
    fn suspended(&mut self) {
        self.last_full = false;
    }
    fn observe(&mut self, n: usize) {
        let hit = if self.active {
            // A full enlarged buffer provides no evidence of a small tail.
            Self::BASE < n && n < Self::BASE + Self::EXTRA
        } else {
            self.last_full && n <= Self::EXTRA
        };
        self.last_full = n == Self::BASE;
        self.useful += u8::from(hit);
        self.remaining -= 1;
        if self.remaining == 0 {
            self.active = self.useful >= Self::REPEATED;
            self.remaining = Self::SAMPLE;
            self.useful = 0;
            self.last_full = false;
        }
    }
    fn limit(&self, base: usize) -> usize {
        if self.active {
            Self::BASE + Self::EXTRA
        } else {
            base
        }
    }
    fn written(&mut self, tcp: &TcpStream, n: usize, storage: &mut Vec<u8>) {
        if !self.eligible {
            return;
        }
        if self.warm > 0 {
            self.warm = self.warm.saturating_sub(n);
            if self.warm == 0 {
                self.eligible = tcp
                    .local_addr()
                    .is_ok_and(|a| a.ip().to_canonical().is_loopback())
                    && tcp
                        .peer_addr()
                        .is_ok_and(|a| a.ip().to_canonical().is_loopback());
            }
            return;
        }
        self.observe(n);
        if self.active && storage.len() == Self::BASE {
            // This block was already delivered in full. Do not retain a
            // doubled Vec capacity or reallocate on later mode changes.
            *storage = vec![0; Self::BASE + Self::EXTRA];
        }
    }
}

async fn tcp_to_vision<const SERVER_RESPONSE: bool>(
    socket: &TcpStream,
    mut writer: impl AsyncWrite + Unpin,
    buffer_size: usize,
    mut on_read: impl FnMut(usize),
) -> io::Result<()> {
    let mut buf = vec![0; buffer_size];
    let mut room = ReadRoom::new(buffer_size);
    let mut pressure = WriterActivity::new(&WRITERS);
    // Bound the effort to the same initial read count as Vision's TLS filter.
    let mut probes = if SERVER_RESPONSE { 8 } else { 0 };
    loop {
        match socket.try_read(&mut buf[..room.limit(buffer_size)]) {
            Ok(0) => return writer.shutdown().await,
            Ok(n) => {
                on_read(n);
                let mut bytes = &buf[..n];
                if probes > 0 {
                    probes -= 1;
                    if let Some(size) = application_record(bytes) {
                        probes = 0;
                        if size < n {
                            writer.write_all(&bytes[..size]).await?;
                            bytes = &bytes[size..];
                        }
                    }
                }
                writer.write_all(bytes).await?;
                room.written(socket, n, &mut buf);
                pressure.accepted(n);
            }
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                room.suspended();
                writer.flush().await?;
                socket.readable().await?;
            }
            Err(e) => return Err(e),
        }
    }
}

async fn vision_to_tcp<'a>(
    activate: usize,
    mut reader: impl AsyncRead + Unpin,
    socket: &OnceLock<VisionPath>,
    destination: &TcpStream,
    max_buffer: usize,
    start_splice: impl FnOnce() -> Option<(SemaphorePermit<'a>, Pipe)>,
    count_buffered: impl Fn(usize),
    count_direct: impl Fn(usize),
) -> io::Result<()> {
    use futures_util::FutureExt;
    const BATCH: usize = 64 * 1024;
    const INITIAL: usize = 8 * 1024;
    const TLS_RECORD: usize = 16 * 1024;
    let mut buf = vec![0; INITIAL];
    loop {
        let mut n = reader.read(&mut buf).await?;
        // Check the raw transition before interpreting a zero-length
        // read as EOF. The prefix and decoded frame have already been sent.
        if let Some(VisionPath::Raw(source)) = socket.get() {
            debug_assert_eq!(n, 0);
            // Do not tie up two FDs for the unused half of a bulk
            // transfer or for each short request. Drain only available
            // bytes and forward them immediately, including a partial read.
            let mut used = 0usize;
            while used < activate {
                source.readable().await?;
                tokio::task::consume_budget().await;
                let amount = match source.try_read(&mut buf) {
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => continue,
                    Ok(0) => {
                        return SockRef::from(destination).shutdown(Shutdown::Write);
                    }
                    n => n?,
                };

                write(destination, &buf[..amount], &count_direct).await?;
                used += amount;
            }
            // With substantial reverse traffic the process has room for only
            // 32 dedicated pipes. Lend empty pipes across ready directions.
            let loan = LOAN.get().copied().unwrap_or(false);
            if (!loan || WRITERS.load(Relaxed) < 32)
                && let Some((_slot, pipe)) = start_splice()
            {
                tracing::debug!("Vision splice active");
                if let SpliceEnd::Eof =
                    splice_stream(source, destination, pipe, &count_direct, || {
                        if loan {
                            WRITERS.load(Relaxed) >= 32
                        } else {
                            under_pressure(false)
                        }
                    })
                    .await?
                {
                    return Ok(());
                }
            }
            if loan && WRITERS.load(Relaxed) >= 32 {
                tracing::debug!("Vision shared raw");
                return share_ready(source, destination, count_direct, Spares::active()).await;
            }
            // Neither resource scarcity nor a rejected splice can rewind
            // the stream. Any bytes already in the pipe have been drained.
            tracing::debug!("Vision buffered raw");
            return buffered(source, destination, count_direct).await;
        }
        if n == 0 {
            return SockRef::from(destination).shutdown(Shutdown::Write);
        }
        if n == BATCH && buf.len() == BATCH * 2 {
            // Poll for a second ready chunk after a full batch, but
            // never hold the first one until another record arrives.
            match reader.read(&mut buf[n..]).now_or_never() {
                Some(Ok(m)) if m != 0 => n += m,
                Some(result) => {
                    write(destination, &buf[..n], &count_buffered).await?;
                    result?;
                    return SockRef::from(destination).shutdown(Shutdown::Write);
                }
                None => {}
            }
        }
        write(destination, &buf[..n], &count_buffered).await?;
        // Once the transport has ruled out a raw socket, it can return
        // several already-decrypted records in a single read. Never wait
        // for an extra record or grow the buffer on the way to Direct.
        if n == buf.len() {
            if n == INITIAL {
                buf.resize(TLS_RECORD, 0);
            } else if n == TLS_RECORD && matches!(socket.get(), Some(VisionPath::Buffered)) {
                buf.resize(BATCH.min(max_buffer), 0);
            } else if n == BATCH && max_buffer > BATCH {
                buf.resize((BATCH * 2).min(max_buffer), 0);
            }
        }
    }
}

async fn relay_vision(flow: &Flow, near: &TcpStream, meter: &mut Meter) -> Option<io::Result<()>> {
    if matches!(
        crate::vless::reality::raw_read(&mut *meter.stream),
        RawRead::Never
    ) {
        return None;
    }
    let socket = OnceLock::new();
    let (reader, writer) = tokio::io::split(VisionReadGate {
        stream: meter,
        socket: &socket,
        probe: Some(|meter| crate::vless::reality::raw_read(&mut *meter.stream)),
    });
    let size = match flow.snapshot.cfg.optimisation {
        crate::config::Optimisation::Client => 32 * 1024,
        crate::config::Optimisation::Server => 8 * 1024,
    };
    // Meter counts the framed traffic until the socket takes over.
    let up = tcp_to_vision::<false>(near, writer, size, |_| {});
    let down = vision_to_tcp(
        16 * 1024,
        reader,
        &socket,
        near,
        128 * 1024,
        vision_splice,
        |_| {},
        |n| flow.received(n),
    );
    Some(tokio::try_join!(up, down).map(|_| ()))
}

#[cfg(feature = "vless-inbound")]
async fn relay_server_vision(
    flow: &Flow,
    far: &TcpStream,
    stream: &mut dyn crate::engine::IoStream,
) -> Option<io::Result<()>> {
    // Sniffing may have already consumed End. RawRead::Never also
    // describes non-Vision streams, so test the concrete wrapper first.
    if !crate::vless::server::is_vision(stream) {
        return None;
    }
    tracing::debug!("Vision server relay");
    let socket = OnceLock::new();
    let (reader, writer) = tokio::io::split(VisionReadGate {
        stream,
        socket: &socket,
        probe: Some(crate::vless::server::raw_read),
    });
    // The plain destination bypasses Meter in both directions.
    let up = vision_to_tcp(
        16 * 1024,
        reader,
        &socket,
        far,
        SERVER_TLS_RELAY,
        vision_splice,
        |n| flow.sent(n),
        |n| flow.sent(n),
    );
    let (size, mut check_origin) = match flow.snapshot.cfg.optimisation {
        crate::config::Optimisation::Server => (32 * 1024, true),
        crate::config::Optimisation::Client => (8192, false),
    };
    let down = tcp_to_vision::<true>(far, writer, size, |n| {
        flow.received(n);
        // Leave small replies and upload-only connections alone.
        if check_origin && n >= 8192 {
            check_origin = false;
            tune_local_origin(far);
        }
    });
    Some(tokio::try_join!(up, down).map(|_| ()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;
    use tokio::{net::TcpListener, time::timeout};

    #[test]
    fn local_origin_requires_matching_addresses_or_loopback() {
        for (local, remote, expected) in [
            ("127.0.0.1:1010", "127.0.0.2:443", true),
            ("[::1]:1010", "[::1]:443", true),
            ("192.0.2.1:1010", "192.0.2.1:443", true),
            ("192.0.2.1:1010", "192.0.2.2:443", false),
            ("[2001:db8::1]:1010", "[2001:db8::2]:443", false),
            ("[fe80::1%1]:1010", "[fe80::1%2]:443", false),
            ("[::ffff:127.0.0.1]:1010", "[::ffff:127.0.0.2]:443", true),
            ("127.0.0.1:1010", "192.0.2.2:443", false),
        ] {
            assert_eq!(
                same_host(local.parse().unwrap(), remote.parse().unwrap()),
                expected
            );
        }
    }

    #[test]
    fn only_a_complete_initial_record_can_be_separated() {
        for size in [17u16, 300, 16384 + 256] {
            let mut record = vec![23, 3, 3];
            record.extend_from_slice(&size.to_be_bytes());
            record.resize(5 + usize::from(size), 29);
            assert_eq!(application_record(&record[..record.len() - 1]), None);
            let end = record.len();
            assert_eq!(application_record(&record), Some(end));
            for byte in [23, 3, 3, 0, 100, 34] {
                record.push(byte);
                assert_eq!(application_record(&record), Some(end));
            }
            record[end] = 22;
            assert_eq!(application_record(&record), None);
        }
        for invalid in [0u16, 16, 16384 + 257] {
            let mut record = vec![23, 3, 3];
            record.extend_from_slice(&invalid.to_be_bytes());
            record.resize(5 + usize::from(invalid), 0);
            assert_eq!(application_record(&record), None);
        }
        assert_eq!(application_record(b"plain TCP"), None);
    }

    #[tokio::test]
    async fn buffered_raw_relay_yields_before_consuming_another_ready_chunk() -> io::Result<()> {
        use std::{
            sync::atomic::{AtomicUsize, Ordering},
            time::Duration,
        };

        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let (mut client, (source, _)) = tokio::try_join!(
            TcpStream::connect(listener.local_addr()?),
            listener.accept()
        )?;
        let (destination, (mut origin, _)) = tokio::try_join!(
            TcpStream::connect(listener.local_addr()?),
            listener.accept()
        )?;
        let payload = vec![0x51; 32 * 1024];
        client.write_all(&payload).await?;
        client.shutdown().await?;
        let relay = tokio::spawn(async move {
            assert_eq!(source.peek(&mut [0]).await?, 1);
            destination.writable().await?;
            // A busy sibling in the same join may have used this turn.
            // Both sockets are ready, so neither provides a natural yield.
            for _ in 0..1024 {
                if !tokio::task::coop::has_budget_remaining() {
                    break;
                }
                tokio::task::consume_budget().await;
            }
            assert!(!tokio::task::coop::has_budget_remaining());
            let bytes = AtomicUsize::new(0);
            let mut copy = std::pin::pin!(buffered(&source, &destination, |n| {
                bytes.fetch_add(n, Ordering::Relaxed);
            }));
            let first = futures_util::poll!(&mut copy);
            assert_eq!(
                bytes.load(Ordering::Relaxed),
                0,
                "raw fallback ignored the exhausted budget"
            );
            assert!(first.is_pending());
            copy.await?;
            Ok::<_, io::Error>(bytes.load(Ordering::Relaxed))
        });
        let mut received = Vec::new();
        timeout(Duration::from_secs(3), async {
            let count = relay.await.map_err(io::Error::other)??;
            assert_eq!(count, payload.len());
            origin.read_to_end(&mut received).await
        })
        .await??;
        assert_eq!(received, payload);
        Ok(())
    }

    #[test]
    fn protected_direction_only_counts_large_writers() {
        assert!(!should_defer(31, 90, 32, true));
        assert!(should_defer(32, 32, 32, true));
        assert!(!should_defer(32, 32, 32, false));
        assert!(should_defer(32, 33, 32, false));
        assert!(!should_defer(100, 31, 32, true));
        assert!(should_defer(100, 0, 0, true));
        let writers = AtomicUsize::new(0);
        let base = 0;
        let mut active = WriterActivity::new(&writers);
        active.accepted(MINIMUM - 1);
        assert_eq!(writers.load(Relaxed), base);
        active.accepted(1);
        active.accepted(MINIMUM);
        assert_eq!(writers.load(Relaxed), base + 1);
        drop(active);
        assert_eq!(writers.load(Relaxed), base);
    }

    #[tokio::test]
    async fn releasing_a_pipe_drains_all_bytes_before_buffered_reads() -> io::Result<()> {
        use std::cell::Cell;
        use tokio::{
            net::TcpListener,
            time::{Duration, timeout},
        };
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let (mut client, (source, _)) = tokio::try_join!(
            TcpStream::connect(listener.local_addr()?),
            listener.accept()
        )?;
        let (destination, (mut origin, _)) = tokio::try_join!(
            TcpStream::connect(listener.local_addr()?),
            listener.accept()
        )?;
        let expected: Vec<u8> = (0..1_072_893).map(|i| (i % 251) as u8).collect();
        let sent = Cell::new(0);
        let delivered = |n| sent.set(sent.get() + n);
        let handoff = async {
            let r = splice_stream(&source, &destination, Pipe::new()?, &delivered, || {
                sent.get() >= 64 * 1024
            })
            .await?;
            assert!(matches!(r, SpliceEnd::Buffered));
            assert!(sent.get() >= 64 * 1024 && sent.get() < expected.len());
            buffered(&source, &destination, delivered).await
        };
        let producer = async {
            for chunk in expected.chunks(11041) {
                client.write_all(chunk).await?;
            }
            client.shutdown().await
        };
        let consumer = async {
            let mut actual = vec![];
            origin.read_to_end(&mut actual).await?;
            assert_eq!(actual, expected);
            Ok::<_, io::Error>(())
        };
        timeout(Duration::from_secs(5), async {
            tokio::try_join!(producer, handoff, consumer)
        })
        .await??;
        assert_eq!(sent.get(), expected.len());
        Ok(())
    }

    #[test]
    fn read_room_works_for_multiple_short_lengths() {
        for n in [1, 2, 7, 44, 52, 72, 96, 100, 191, 255, 257, 600] {
            let mut r = ReadRoom::new(32768);
            for _ in 0..32 {
                r.observe(32768);
                r.observe(n);
            }
            assert_eq!(r.active, n < 256);
            if r.active {
                for _ in 0..64 {
                    r.observe(32768 + n);
                }
                assert!(r.active);
                for _ in 0..64 {
                    r.observe(8192);
                }
                assert!(!r.active);
            }
        }
    }

    #[test]
    fn short_tails_need_repeated_hits_and_do_not_cross_a_wait() {
        let mut r = ReadRoom::new(32768);
        assert!(r.eligible);
        assert!(!ReadRoom::new(8192).eligible);
        for _ in 0..32 {
            r.observe(32768);
            r.suspended();
            r.observe(96);
        }
        assert!(!r.active);
        for i in 0..32 {
            r.observe(32768);
            r.observe(if i < 7 { 96 } else { 8192 });
        }
        assert!(!r.active);
        for i in 0..32 {
            r.observe(32768);
            r.observe(if i < 8 { 96 } else { 8192 });
        }
        assert_eq!(r.limit(32768), 33024);
        for _ in 0..64 {
            r.observe(32768 + 96);
        }
        assert!(r.active);
        for _ in 0..64 {
            r.observe(33024);
        }
        assert_eq!(r.limit(32768), 32768);
        for _ in 0..64 {
            r.observe(32768);
        }
        assert!(!r.active);
    }

    #[tokio::test]
    async fn adaptive_local_input_keeps_partial_writes_and_eof() -> io::Result<()> {
        use tokio::{
            net::TcpListener,
            time::{Duration, timeout},
        };
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let (mut client, (source, _)) = tokio::try_join!(
            TcpStream::connect(listener.local_addr()?),
            listener.accept()
        )?;
        // Deliberately keep output capacity much smaller than one write
        // and end the input with a final incomplete producer batch.
        let (mut rd, wr) = tokio::io::duplex(1567);
        let total = (1024 * 1024) + 19 * (ReadRoom::BASE + 96) + 7;
        let bytes: Vec<u8> = (0..total).map(|i| (i % 251) as u8).collect();
        let delivered = std::cell::Cell::new(0);
        let send = async {
            for chunk in bytes.chunks(ReadRoom::BASE + 96) {
                client.write_all(chunk).await?;
            }
            client.shutdown().await
        };
        let read = async {
            let mut out = Vec::new();
            rd.read_to_end(&mut out).await?;
            assert_eq!(out, bytes);
            Ok::<_, io::Error>(())
        };
        let tx = tcp_to_vision::<true>(&source, wr, ReadRoom::BASE, |n| {
            delivered.set(delivered.get() + n)
        });
        timeout(Duration::from_secs(5), async {
            tokio::try_join!(send, tx, read)
        })
        .await??;
        assert_eq!(delivered.get(), total);
        Ok(())
    }

    #[tokio::test]
    async fn reuse_only_empty_pipes_across_independent_streams() -> io::Result<()> {
        use std::{sync::Arc, time::Duration};
        let bank = Arc::new(Spares::default());
        let weak = Arc::downgrade(&bank);
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let mut last_fd = None;
        for tag in [0xa7u8, 0x5c] {
            let (mut client, (source, _)) = tokio::try_join!(
                TcpStream::connect(listener.local_addr()?),
                listener.accept()
            )?;
            let (destination, (mut origin, _)) = tokio::try_join!(
                TcpStream::connect(listener.local_addr()?),
                listener.accept()
            )?;
            let bytes = std::sync::Arc::new(AtomicUsize::new(0));
            let out = bytes.clone();
            let relay = tokio::spawn(share_ready_wrapper(source, destination, bank.clone(), out));
            let payload = vec![tag; CHUNK + 117];
            timeout(Duration::from_secs(3), async {
                client.write_all(&payload).await?;
                let mut seen = vec![0; payload.len()];
                origin.read_exact(&mut seen).await?;
                assert_eq!(seen, payload);
                // Parked, with the input still open. The next direction may use the pipe.
                loop {
                    if !bank.empty.lock().unwrap().is_empty() {
                        break;
                    }
                    tokio::task::yield_now().await;
                }
                let fd = bank.empty.lock().unwrap()[0].1.read.as_raw_fd();
                if let Some(old) = last_fd {
                    assert_eq!(fd, old);
                }
                last_fd = Some(fd);
                assert_eq!(bytes.load(Relaxed), payload.len());
                relay.abort();
                assert!(relay.await.unwrap_err().is_cancelled());
                assert_eq!(origin.read(&mut [0]).await?, 0);
                Ok::<_, io::Error>(())
            })
            .await??;
        }
        drop(bank);
        assert!(weak.upgrade().is_none());
        Ok(())
    }

    async fn share_ready_wrapper(
        src: TcpStream,
        dst: TcpStream,
        bank: std::sync::Arc<Spares>,
        bytes: std::sync::Arc<AtomicUsize>,
    ) -> io::Result<()> {
        share_ready(
            &src,
            &dst,
            |n| {
                bytes.fetch_add(n, Relaxed);
            },
            bank,
        )
        .await
    }

    #[tokio::test]
    async fn cancelled_pending_output_never_returns_a_dirty_pipe() -> io::Result<()> {
        use std::{sync::Arc, time::Duration};
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let (mut client, (source, _)) = tokio::try_join!(
            TcpStream::connect(listener.local_addr()?),
            listener.accept()
        )?;
        let (destination, (mut origin, _)) = tokio::try_join!(
            TcpStream::connect(listener.local_addr()?),
            listener.accept()
        )?;
        let bank = Arc::new(Spares::default());
        let (slot, pipe) = vision_splice().expect("test needs splice");
        let probe = pipe.read.try_clone()?;
        bank.empty.lock().unwrap().push((slot, pipe));
        // Prevent progress in the write half. Do not rely on any chosen packet size.
        SockRef::from(&destination).set_send_buffer_size(4096)?;
        SockRef::from(&origin).set_recv_buffer_size(4096)?;
        let bytes = Arc::new(AtomicUsize::new(0));
        let relay = tokio::spawn(share_ready_wrapper(
            source,
            destination,
            bank.clone(),
            bytes.clone(),
        ));
        let sender =
            tokio::spawn(async move { client.write_all(&vec![0x74; 4 * 1024 * 1024]).await });
        timeout(Duration::from_secs(3), async {
            loop {
                let mut unread: libc::c_int = 0;
                // FIONREAD reports the number of bytes, without consuming the pipe.
                assert_eq!(
                    unsafe { libc::ioctl(probe.as_raw_fd(), libc::FIONREAD, &mut unread) },
                    0
                );
                if unread > 0 && bank.empty.lock().unwrap().is_empty() {
                    break;
                }
                tokio::task::yield_now().await;
            }
        })
        .await?;
        relay.abort();
        assert!(relay.await.unwrap_err().is_cancelled());
        sender.abort();
        let _ = sender.await;
        assert!(bank.empty.lock().unwrap().is_empty());
        // Retaining a duplicate read fd for inspection must not let queued data
        // appear in any subsequent connection.
        drop(probe);
        let mut delivered = Vec::new();
        timeout(Duration::from_secs(3), origin.read_to_end(&mut delivered)).await??;
        assert_eq!(bytes.load(Relaxed), delivered.len());
        assert!(delivered.iter().all(|&b| b == 0x74));
        Ok(())
    }

    #[test]
    fn late_drain_after_departure_does_not_restore_surplus() {
        let start = RELAYS.available_permits();
        let bank = Spares::default();
        let remaining = Borrower::new(&bank);
        let departing = Borrower::new(&bank);
        let draining = vision_splice().unwrap();
        bank.recycle(vision_splice().unwrap());
        drop(departing);
        bank.recycle(draining);
        assert_eq!(bank.empty.lock().unwrap().len(), 1);
        assert_eq!(start - RELAYS.available_permits(), 1);
        drop(remaining);
        drop(bank);
        assert_eq!(RELAYS.available_permits(), start);
    }

    #[tokio::test]
    async fn cancel_idle_borrowers_reclaims_empty_pairs_without_crossing_streams() -> io::Result<()>
    {
        use std::{sync::Arc, time::Duration};
        for preserve in [true, false] {
            timeout(Duration::from_secs(8), async {
                let start = RELAYS.available_permits();
                let bank = Arc::new(Spares::default());
                bank.preserve_high_water.store(preserve, Relaxed);
                let mut sessions = Vec::new();
                for tag in 0..32u8 {
                    let (client, src, dst, target) = loan_sockets().await?;
                    let counter = Arc::new(AtomicUsize::new(0));
                    let task =
                        tokio::spawn(share_ready_wrapper(src, dst, bank.clone(), counter.clone()));
                    sessions.push((tag, client, target, counter, task));
                }
                while bank.borrowers.load(Relaxed) != 32 {
                    tokio::task::yield_now().await;
                }
                // A readiness notification may race the arrival of later
                // borrowers. Seed the same high-water mark only once all
                // tasks have registered, before any body is submitted.
                let initial = bank.empty.lock().unwrap().len();
                assert!(initial <= 32);
                for _ in initial..32 {
                    bank.empty.lock().unwrap().push(vision_splice().unwrap());
                }
                let primed = bank.empty.lock().unwrap().len();
                assert_eq!(primed, 32);
                for (tag, client, _, _, _) in &mut sessions {
                    client.write_all(&[*tag; 4096]).await?;
                }
                for (tag, _, target, counter, _) in &mut sessions {
                    let mut buf = [0; 4096];
                    target.read_exact(&mut buf).await?;
                    assert_eq!(buf, [*tag; 4096]);
                    assert_eq!(counter.load(Relaxed), 4096);
                }
                assert_eq!(bank.borrowers.load(Relaxed), 32);
                let after_body = bank.empty.lock().unwrap().len();
                assert_eq!(after_body, 32);
                let (_, mut client, mut target, count, survivor) = sessions.pop().unwrap();
                for (_, _, _, _, task) in &sessions {
                    task.abort();
                }
                for (_, client, target, _, task) in sessions {
                    assert!(task.await.unwrap_err().is_cancelled());
                    drop((client, target));
                }
                tokio::time::sleep(Duration::from_millis(100)).await;
                assert_eq!(bank.borrowers.load(Relaxed), 1);
                let kept = bank.empty.lock().unwrap().len();
                assert_eq!(kept, if preserve { 32 } else { 1 });
                assert_eq!(start - RELAYS.available_permits(), kept);
                eprintln!(
                    "LAB_BURST preserve={} cancelled=31 live=1 kept={kept} permits={kept}",
                    u8::from(preserve)
                );
                drop(bank);
                client.write_all(b"last").await?;
                client.shutdown().await?;
                let mut last = Vec::new();
                target.read_to_end(&mut last).await?;
                survivor.await??;
                assert_eq!(last, b"last");
                assert_eq!(count.load(Relaxed), 4100);
                assert_eq!(RELAYS.available_permits(), start);
                Ok::<_, io::Error>(())
            })
            .await??;
        }
        Ok(())
    }

    #[tokio::test]
    async fn one_idle_relay_returns_surplus_and_frees_the_last_pair_at_eof() -> io::Result<()> {
        use std::{sync::Arc, time::Duration};
        let (mut client, source, destination, mut target) = loan_sockets().await?;
        let permits = RELAYS.available_permits();
        let bank = Spares::active();
        let observer = Arc::downgrade(&bank);
        let active = bank.clone();
        let burst: Vec<_> = (0..31).map(|_| Borrower::new(&active)).collect();
        let mut fds = Vec::new();
        for _ in 0..32 {
            let item = vision_splice().expect("test requires spare fds");
            fds.push((item.1.read.as_raw_fd(), item.1.write.as_raw_fd()));
            bank.empty.lock().unwrap().push(item);
        }
        let count = Arc::new(AtomicUsize::new(0));
        let relay = tokio::spawn(share_ready_wrapper(
            source,
            destination,
            bank,
            count.clone(),
        ));
        client.write_all(&[0x43; 4096]).await?;
        let mut seen = [0; 4096];
        timeout(Duration::from_secs(3), target.read_exact(&mut seen)).await??;
        assert_eq!(seen, [0x43; 4096]);
        assert_eq!(active.borrowers.load(Relaxed), 32);
        assert_eq!(active.empty.lock().unwrap().len(), 32);
        assert_eq!(permits - RELAYS.available_permits(), 32);
        drop(burst);
        assert_eq!(active.borrowers.load(Relaxed), 1);
        drop(active);
        for delay in [50, 1200, 3000] {
            tokio::time::sleep(Duration::from_millis(delay)).await;
            let spare = observer.upgrade().unwrap();
            let held = spare.empty.lock().unwrap().len();
            assert_eq!(held, 1);
            let fds_live = fds
                .iter()
                .flat_map(|&(a, b)| [a, b])
                .filter(|fd| std::fs::read_link(format!("/proc/self/fd/{fd}")).is_ok())
                .count();
            assert_eq!(fds_live, 2);
            let used = permits - RELAYS.available_permits();
            assert_eq!(used, 1);
            eprintln!("LAB_IDLE wait_ms={delay} held={held} fds={fds_live} permits={used}");
        }
        client.shutdown().await?;
        assert_eq!(
            timeout(Duration::from_secs(3), target.read(&mut [0])).await??,
            0
        );
        timeout(Duration::from_secs(3), relay).await???;
        assert_eq!(count.load(Relaxed), 4096);
        assert!(observer.upgrade().is_none());
        assert_eq!(RELAYS.available_permits(), permits);
        assert!(
            fds.iter()
                .flat_map(|&(a, b)| [a, b])
                .all(|fd| std::fs::read_link(format!("/proc/self/fd/{fd}")).is_err())
        );
        eprintln!("LAB_IDLE wait_ms=0 held=0 fds=0 permits=0");
        Ok(())
    }

    async fn loan_sockets() -> io::Result<(TcpStream, TcpStream, TcpStream, TcpStream)> {
        let l = TcpListener::bind("127.0.0.1:0").await?;
        let (client, (src, _)) = tokio::try_join!(TcpStream::connect(l.local_addr()?), l.accept())?;
        let (dst, (origin, _)) = tokio::try_join!(TcpStream::connect(l.local_addr()?), l.accept())?;
        Ok((client, src, dst, origin))
    }

    #[tokio::test]
    async fn partial_splice_then_buffered_preserves_body_and_never_relends() -> io::Result<()> {
        use std::{sync::Arc, time::Duration};
        let (mut client, source, destination, mut target) = loan_sockets().await?;
        let permits = RELAYS.available_permits();
        let bank = Arc::new(Spares::default());
        let count = AtomicUsize::new(0);
        let body: Vec<u8> = (0..CHUNK + 117).map(|i| (i % 251) as u8).collect();
        client.write_all(&body[..4096]).await?;
        // Execute a real short splice, then simulate unsupported output.
        DRAIN_TEST.set(1);
        let job = share_ready(
            &source,
            &destination,
            |n| {
                count.fetch_add(n, Relaxed);
            },
            bank.clone(),
        );
        let mut got = Vec::new();
        timeout(Duration::from_secs(4), async {
            tokio::try_join!(
                job,
                async {
                    client.write_all(&body[4096..]).await?;
                    client.shutdown().await
                },
                target.read_to_end(&mut got)
            )
        })
        .await??;
        assert_eq!(DRAIN_TEST.replace(0), 3);
        assert_eq!(got, body);
        assert_eq!(count.load(Relaxed), got.len());
        assert!(bank.empty.lock().unwrap().is_empty());
        assert_eq!(RELAYS.available_permits(), permits);
        Ok(())
    }

    #[test]
    fn leave_fd_headroom_and_charge_both_directions() {
        assert!(!vision_fd_room(225, 256));
        assert!(vision_fd_room(831, 1024));
        assert!(!vision_fd_room(832, 1024));
        assert!(vision_fd_room(1400, libc::RLIM_INFINITY));
        let pool = Semaphore::new(96);
        let ordinary = (0..32)
            .map(|_| pool.try_acquire_many(3).unwrap())
            .collect::<Vec<_>>();
        assert!(pool.try_acquire().is_err());
        drop(ordinary);
        let focused = (0..96)
            .map(|_| pool.try_acquire().unwrap())
            .collect::<Vec<_>>();
        assert!(pool.try_acquire().is_err());
        drop(focused);
        assert_eq!(pool.available_permits(), 96);
    }

    #[tokio::test]
    async fn idle_and_short_raw_directions_do_not_reserve_splice_pipes() -> io::Result<()> {
        use std::{cell::Cell, time::Duration};
        for n in [0, 47, 8191, 8192, 8193, 196613] {
            let listener = TcpListener::bind("127.0.0.1:0").await?;
            let (mut client, (mut source, _)) = tokio::try_join!(
                TcpStream::connect(listener.local_addr()?),
                listener.accept()
            )?;
            let (destination, (mut origin, _)) = tokio::try_join!(
                TcpStream::connect(listener.local_addr()?),
                listener.accept()
            )?;
            let expected: Vec<u8> = (0..n).map(|i| (i % 251) as u8).collect();
            let credits = Semaphore::new(1);
            let opened = Cell::new(0);
            let forwarded = Cell::new(0);
            let path = OnceLock::new();
            let gate = VisionReadGate {
                stream: &mut source,
                socket: &path,
                probe: Some(|s| RawRead::Socket(s)),
            };
            let relay = vision_to_tcp(
                8192,
                gate,
                &path,
                &destination,
                128 * 1024,
                || {
                    assert!(forwarded.get() >= 8192);
                    opened.set(opened.get() + 1);
                    Some((credits.try_acquire().ok()?, Pipe::new().ok()?))
                },
                |_| panic!("unexpected framed byte"),
                |m| forwarded.set(forwarded.get() + m),
            );
            let producer = async {
                for chunk in expected.chunks(1013) {
                    client.write_all(chunk).await?;
                }
                client.shutdown().await
            };
            let receiver = async {
                let mut out = vec![];
                origin.read_to_end(&mut out).await?;
                assert_eq!(out, expected);
                Ok::<_, io::Error>(())
            };
            timeout(Duration::from_secs(3), async {
                tokio::try_join!(producer, relay, receiver)
            })
            .await??;
            assert_eq!(opened.get(), usize::from(n >= 8192));
            assert_eq!(forwarded.get(), n);
            assert_eq!(credits.available_permits(), 1);
        }
        Ok(())
    }

    #[tokio::test]
    async fn raw_handoff_releases_the_permit_on_pipe_failure_or_cancellation() -> io::Result<()> {
        use std::{cell::Cell, time::Duration};
        for (capacity, fail, cancel) in [(0, false, false), (1, true, false), (1, false, true)] {
            let permits = Semaphore::new(capacity);
            let listener = TcpListener::bind("127.0.0.1:0").await?;
            let (mut client, (mut source, _)) = tokio::try_join!(
                TcpStream::connect(listener.local_addr()?),
                listener.accept()
            )?;
            let (destination, (mut origin, _)) = tokio::try_join!(
                TcpStream::connect(listener.local_addr()?),
                listener.accept()
            )?;
            let path = OnceLock::new();
            let gate = VisionReadGate {
                stream: &mut source,
                socket: &path,
                probe: Some(|socket| RawRead::Socket(socket)),
            };
            let bytes = Cell::new(0);
            let opened = Cell::new(false);
            let relay = vision_to_tcp(
                0,
                gate,
                &path,
                &destination,
                128 * 1024,
                || {
                    let slot = permits.try_acquire().ok()?;
                    opened.set(true);
                    if fail {
                        return None;
                    }
                    Some((slot, Pipe::new().ok()?))
                },
                |_| panic!("raw byte counted as framed"),
                |n| bytes.set(bytes.get() + n),
            );
            client.write_all(b"raw").await?;
            if !cancel {
                client.shutdown().await?;
            }
            let check = async {
                let mut out = [0; 3];
                origin.read_exact(&mut out).await?;
                assert_eq!(&out, b"raw");
                assert_eq!(
                    permits.available_permits(),
                    if cancel { 0 } else { capacity }
                );
                if !cancel {
                    assert_eq!(origin.read(&mut [0]).await?, 0);
                }
                Ok::<_, io::Error>(())
            };
            timeout(Duration::from_secs(2), async {
                if cancel {
                    tokio::select! {
                        _ = relay => panic!("relay should still be waiting for EOF"),
                        result = check => result,
                    }
                } else {
                    tokio::try_join!(relay, check).map(|_| ())
                }
            })
            .await??;
            assert_eq!(permits.available_permits(), capacity);
            assert_eq!(opened.get(), capacity != 0);
            assert_eq!(bytes.get(), 3);
        }
        Ok(())
    }

    #[tokio::test]
    async fn buffered_vision_grows_after_full_read_and_preserves_eof() -> io::Result<()> {
        for buffered in [false, true] {
            let listener = TcpListener::bind("127.0.0.1:0").await?;
            let (output, (mut input, _)) = tokio::try_join!(
                TcpStream::connect(listener.local_addr()?),
                listener.accept()
            )?;
            let payload = (0..(8192 + 16384 + 65536 + 7))
                .map(|i| (i % 251) as u8)
                .collect::<Vec<_>>();
            let mut received = Vec::new();
            let sizes = RefCell::new(Vec::new());
            let socket = OnceLock::new();
            let mut reader = io::Cursor::new(&payload);
            let gated = VisionReadGate {
                stream: &mut reader,
                socket: &socket,
                probe: if buffered {
                    Some(|_| RawRead::Never)
                } else {
                    Some(|_| RawRead::NotYet)
                },
            };
            let relay = vision_to_tcp(
                0,
                gated,
                &socket,
                &output,
                128 * 1024,
                || panic!("buffered path requested a splice pipe"),
                |n| sizes.borrow_mut().push(n),
                |_| panic!("no raw socket available"),
            );
            let (_, total) = timeout(std::time::Duration::from_secs(5), async {
                tokio::try_join!(relay, input.read_to_end(&mut received))
            })
            .await??;
            assert_eq!(total, payload.len());
            assert_eq!(received, payload);
            if buffered {
                assert_eq!(sizes.into_inner(), [8192, 16384, 65536, 7]);
            } else {
                assert_eq!(
                    sizes.into_inner(),
                    [8192, 16384, 16384, 16384, 16384, 16384, 7]
                );
            }
        }
        Ok(())
    }

    #[tokio::test]
    async fn buffered_vision_forwards_ready_bytes_before_waiting_or_returning_an_error() {
        use tokio::io::AsyncWriteExt;

        struct FailAfterBody;
        impl AsyncRead for FailAfterBody {
            fn poll_read(
                self: Pin<&mut Self>,
                _: &mut Context<'_>,
                _: &mut ReadBuf<'_>,
            ) -> Poll<io::Result<()>> {
                Poll::Ready(Err(io::ErrorKind::ConnectionReset.into()))
            }
        }

        timeout(std::time::Duration::from_secs(5), async {
            for fail in [false, true] {
                let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
                let (output, (mut input, _)) = tokio::try_join!(
                    TcpStream::connect(listener.local_addr().unwrap()),
                    listener.accept()
                )
                .unwrap();
                // Fill each growth threshold, then finish the first 64 KiB
                // read in the double-sized buffer. There is no second chunk.
                let payload = vec![37; 8192 + 16384 + 2 * 65536];
                let (mut delayed, source) = tokio::io::duplex(16);
                let last: Box<dyn AsyncRead + Unpin> = if fail {
                    Box::new(FailAfterBody)
                } else {
                    Box::new(source)
                };
                let reader = io::Cursor::new(&payload).chain(last);
                let path = OnceLock::from(VisionPath::Buffered);
                let relay = vision_to_tcp(
                    0,
                    reader,
                    &path,
                    &output,
                    128 * 1024,
                    || panic!("unexpected pipe allocation"),
                    |_| {},
                    |_| panic!("unexpected splice"),
                );
                let check = async {
                    let mut received = vec![0; payload.len()];
                    input.read_exact(&mut received).await.unwrap();
                    assert_eq!(received, payload);
                    if !fail {
                        delayed.shutdown().await.unwrap();
                    }
                };
                let (result, ()) = tokio::join!(relay, check);
                if fail {
                    assert_eq!(result.unwrap_err().kind(), io::ErrorKind::ConnectionReset);
                } else {
                    result.unwrap();
                }
            }
        })
        .await
        .unwrap();
    }
}
