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
use xray_proxy::vless::RawRead;

const CHUNK: usize = 256 * 1024;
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

async fn copy(
    src: &TcpStream,
    dst: &TcpStream,
    pipe: Pipe,
    count: impl Fn(usize),
) -> io::Result<()> {
    loop {
        let mut pending = match src
            .async_io(Interest::READABLE, || splice(src, &pipe.write, CHUNK))
            .await
        {
            Ok(0) => return SockRef::from(dst).shutdown(Shutdown::Write),
            Ok(n) => n,
            Err(e) if unavailable(&e) => return buffered(src, dst, count).await,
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
                    return buffered(src, dst, count).await;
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
    match flow.out()?.kind.as_str() {
        "vless" => relay_vision(flow, near?, meter).await,
        "direct" => {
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

struct VisionReadGate<'a, T: ?Sized> {
    stream: &'a mut T,
    socket: &'a OnceLock<TcpStream>,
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
                        let _ = self.socket.set(socket);
                        // The download loop checks the socket before treating
                        // an empty read as EOF.
                        return Poll::Ready(Ok(()));
                    }
                }
                RawRead::Never => self.probe = None,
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

async fn tcp_to_vision(
    socket: &TcpStream,
    mut writer: impl AsyncWrite + Unpin,
    buffer_size: usize,
    count_read: impl Fn(usize),
) -> io::Result<()> {
    let mut buf = vec![0; buffer_size];
    loop {
        match socket.try_read(&mut buf) {
            Ok(0) => return writer.shutdown().await,
            Ok(n) => {
                count_read(n);
                writer.write_all(&buf[..n]).await?;
            }
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                writer.flush().await?;
                socket.readable().await?;
            }
            Err(e) => return Err(e),
        }
    }
}

async fn vision_to_tcp(
    mut reader: impl AsyncRead + Unpin,
    socket: &OnceLock<TcpStream>,
    destination: &TcpStream,
    pipe: Pipe,
    count_buffered: impl Fn(usize),
    count_direct: impl Fn(usize),
) -> io::Result<()> {
    const INITIAL: usize = 8 * 1024;
    const TLS_RECORD: usize = 16 * 1024;
    let mut buf = vec![0; INITIAL];
    loop {
        let n = reader.read(&mut buf).await?;
        if let Some(source) = socket.get() {
            tracing::debug!("Vision splice active");
            return copy(source, destination, pipe, count_direct).await;
        }
        if n == 0 {
            return SockRef::from(destination).shutdown(Shutdown::Write);
        }
        write(destination, &buf[..n], &count_buffered).await?;
        // A peer can keep sending full TLS records without switching to Direct.
        // Grow only after the handshake has filled our small read buffer.
        if n == INITIAL && buf.len() == INITIAL {
            buf.resize(TLS_RECORD, 0);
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
    let _slot = permit()?;
    let pipe = Pipe::new().ok()?;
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
    let up = tcp_to_vision(near, writer, size, |_| {});
    let down = vision_to_tcp(reader, &socket, near, pipe, |_| {}, |n| flow.received(n));
    Some(tokio::try_join!(up, down).map(|_| ()))
}

#[cfg(feature = "vless-inbound")]
async fn relay_server_vision(
    flow: &Flow,
    far: &TcpStream,
    stream: &mut dyn crate::engine::IoStream,
) -> Option<io::Result<()>> {
    let probe = crate::vless::server::raw_read;
    if matches!(probe(stream), RawRead::Never) {
        return None;
    }
    let _slot = permit()?;
    let socket = OnceLock::new();
    let pipe = Pipe::new().ok()?;
    let (reader, writer) = tokio::io::split(VisionReadGate {
        stream,
        socket: &socket,
        probe: Some(probe),
    });
    // The plain destination bypasses Meter in both directions.
    let up = vision_to_tcp(
        reader,
        &socket,
        far,
        pipe,
        |n| flow.sent(n),
        |n| flow.sent(n),
    );
    let size = match flow.snapshot.cfg.optimisation {
        crate::config::Optimisation::Server => 32 * 1024,
        crate::config::Optimisation::Client => 8192,
    };
    let down = tcp_to_vision(far, writer, size, |n| flow.received(n));
    Some(tokio::try_join!(up, down).map(|_| ()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;
    use tokio::{net::TcpListener, time::timeout};

    #[tokio::test]
    async fn buffered_vision_grows_after_full_read_and_preserves_eof() -> io::Result<()> {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let (output, (mut input, _)) = tokio::try_join!(
            TcpStream::connect(listener.local_addr()?),
            listener.accept()
        )?;
        let payload = (0..40967).map(|i| (i % 251) as u8).collect::<Vec<_>>();
        let mut received = Vec::new();
        let sizes = RefCell::new(Vec::new());
        let socket = OnceLock::new();
        let relay = vision_to_tcp(
            io::Cursor::new(&payload),
            &socket,
            &output,
            Pipe::new()?,
            |n| sizes.borrow_mut().push(n),
            |_| panic!("no raw socket available"),
        );
        let (_, total) = timeout(std::time::Duration::from_secs(5), async {
            tokio::try_join!(relay, input.read_to_end(&mut received))
        })
        .await??;
        assert_eq!(total, payload.len());
        assert_eq!(received, payload);
        assert_eq!(sizes.into_inner(), [8192, 16384, 16384, 7]);
        Ok(())
    }
}
