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
static RELAYS: Semaphore = Semaphore::const_new(32);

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
        // Two pipes per relay cap requested pipe space at 16 MiB. The default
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
    Unsupported,
}

async fn copy(
    src: &TcpStream,
    dst: &TcpStream,
    pipe: Pipe,
    count: impl Fn(usize),
) -> io::Result<()> {
    match splice_stream(src, dst, pipe, &count).await? {
        SpliceEnd::Eof => Ok(()),
        SpliceEnd::Unsupported => buffered(src, dst, count).await,
    }
}

async fn splice_stream(
    src: &TcpStream,
    dst: &TcpStream,
    pipe: Pipe,
    count: impl Fn(usize),
) -> io::Result<SpliceEnd> {
    loop {
        let mut pending = match src
            .async_io(Interest::READABLE, || splice(src, &pipe.write, CHUNK))
            .await
        {
            Ok(0) => {
                SockRef::from(dst).shutdown(Shutdown::Write)?;
                return Ok(SpliceEnd::Eof);
            }
            Ok(n) => n,
            Err(e) if unavailable(&e) => return Ok(SpliceEnd::Unsupported),
            Err(e) => return Err(e),
        };
        while pending != 0 {
            match dst
                .async_io(Interest::WRITABLE, || splice(&pipe.read, dst, pending))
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
                        write(dst, &buf[..n], &count).await?;
                        pending -= n;
                    }
                    return Ok(SpliceEnd::Unsupported);
                }
                Err(e) => return Err(e),
            }
        }
    }
}

fn permit() -> Option<SemaphorePermit<'static>> {
    // Splice has no MSG_NOSIGNAL equivalent. Respect an embedding process's
    // SIGPIPE disposition by using the existing socket copy path in that case.
    let mut sigpipe: libc::sigaction = unsafe { std::mem::zeroed() };
    if unsafe { libc::sigaction(libc::SIGPIPE, std::ptr::null(), &mut sigpipe) } < 0
        || sigpipe.sa_sigaction != libc::SIG_IGN
    {
        return None;
    }
    RELAYS.try_acquire().ok()
}

// Do not reserve a slot for a stream which may stay in TLS forever.
fn vision_splice() -> Option<(SemaphorePermit<'static>, Pipe)> {
    let slot = permit()?;
    Some((slot, Pipe::new().ok()?))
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
    let _slot = permit()?;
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
    let _slot = permit()?;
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

async fn tcp_to_vision<const SERVER_RESPONSE: bool>(
    socket: &TcpStream,
    mut writer: impl AsyncWrite + Unpin,
    buffer_size: usize,
    mut on_read: impl FnMut(usize),
) -> io::Result<()> {
    let mut buf = vec![0; buffer_size];
    // Bound the effort to the same initial read count as Vision's TLS filter.
    let mut probes = if SERVER_RESPONSE { 8 } else { 0 };
    let mut uploaded = 0;
    loop {
        match socket.try_read(&mut buf) {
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
                // Only yield after accepting the entire input slice. Do not
                // defer the server's first record or alter write boundaries.
                if !SERVER_RESPONSE {
                    uploaded += n;
                    if uploaded >= 256 * 1024 {
                        uploaded = 0;
                        tokio::task::yield_now().await;
                    }
                }
            }
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                writer.flush().await?;
                socket.readable().await?;
            }
            Err(e) => return Err(e),
        }
    }
}

async fn vision_to_tcp<'a>(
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
    let mut copied = 0;
    loop {
        let mut n = reader.read(&mut buf).await?;
        // Check the raw transition before interpreting a zero-length
        // read as EOF. The prefix and decoded frame have already been sent.
        if let Some(VisionPath::Raw(source)) = socket.get() {
            debug_assert_eq!(n, 0);
            if let Some((_slot, pipe)) = start_splice() {
                tracing::debug!("Vision splice active");
                if let SpliceEnd::Eof =
                    splice_stream(source, destination, pipe, &count_direct).await?
                {
                    return Ok(());
                }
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
        // Buffered TLS can stay ready on both sides for many records.
        // Yield only after a completed batch, before reading another one.
        copied += n;
        if copied >= 256 * 1024 {
            copied = 0;
            tokio::task::yield_now().await;
        }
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
    async fn ready_vision_reader_bounds_a_single_poll_and_preserves_bytes() -> io::Result<()> {
        use std::cell::Cell;
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let (output, (mut input, _)) = tokio::try_join!(
            TcpStream::connect(listener.local_addr()?),
            listener.accept()
        )?;
        let payload = (0..(2 * 1024 * 1024 + 17))
            .map(|i| (i % 251) as u8)
            .collect::<Vec<_>>();
        let mut received = Vec::new();
        let buffered = OnceLock::from(VisionPath::Buffered);
        let sent = Cell::new(0);
        let mut relay = std::pin::pin!(vision_to_tcp(
            io::Cursor::new(&payload),
            &buffered,
            &output,
            128 * 1024,
            || panic!("buffered path requested splice"),
            |n| sent.set(sent.get() + n),
            |_| panic!("unexpected Direct"),
        ));
        output.writable().await?;
        let first = futures_util::poll!(&mut relay);
        assert!(sent.get() > 0);
        assert!(sent.get() < 384 * 1024, "single poll copied {}", sent.get());
        assert!(first.is_pending());
        let (_, total) = timeout(std::time::Duration::from_secs(3), async {
            tokio::try_join!(relay, input.read_to_end(&mut received))
        })
        .await??;
        assert_eq!(total, payload.len());
        assert_eq!(received, payload);
        Ok(())
    }

    #[tokio::test]
    async fn ready_tcp_uploader_splits_long_turns_and_preserves_input() -> io::Result<()> {
        use std::cell::Cell;
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        SockRef::from(&listener).set_recv_buffer_size(1024 * 1024)?;
        let (mut output, (input, _)) = tokio::try_join!(
            TcpStream::connect(listener.local_addr()?),
            listener.accept()
        )?;
        let payload = (0..640 * 1024 + 19)
            .map(|k| (k % 251) as u8)
            .collect::<Vec<_>>();
        SockRef::from(&input).set_recv_buffer_size(1024 * 1024)?;
        SockRef::from(&output).set_send_buffer_size(1024 * 1024)?;
        output.write_all(&payload).await?;
        output.shutdown().await?;
        let mut peek = vec![0; payload.len()];
        timeout(std::time::Duration::from_secs(2), async {
            while input.peek(&mut peek).await? < 384 * 1024 {
                tokio::task::yield_now().await;
            }
            Ok::<_, io::Error>(())
        })
        .await??;
        let copied = Cell::new(0);
        let mut received = Vec::new();
        {
            let tx = tcp_to_vision::<false>(&input, &mut received, 32768, |n| {
                copied.set(copied.get() + n)
            });
            tokio::pin!(tx);
            let first = futures_util::poll!(&mut tx);
            assert!(
                copied.get() > 0 && copied.get() < 384 * 1024,
                "one turn read {}",
                copied.get()
            );
            assert!(first.is_pending());
            tx.await?;
        }
        assert_eq!(received, payload);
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
