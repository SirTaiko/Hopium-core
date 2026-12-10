use crate::{engine::Flow, meter::Meter};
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

pub(crate) async fn relay(
    flow: &Flow,
    near: &TcpStream,
    far: &TcpStream,
) -> Option<io::Result<()>> {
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

struct VisionReadGate<'a> {
    meter: &'a mut Meter,
    socket: &'a OnceLock<TcpStream>,
    probe: bool,
}

impl AsyncRead for VisionReadGate<'_> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.probe && buf.remaining() != 0 {
            match crate::vless::reality::raw_read(&mut *self.meter.stream) {
                RawRead::Socket(socket) => {
                    // The write half still uses Vision. Give the read half its own
                    // readiness registration after Vision drains its buffered bytes.
                    let socket = SockRef::from(socket)
                        .try_clone()
                        .and_then(|socket| TcpStream::from_std(socket.into()));
                    self.probe = false;
                    if let Ok(socket) = socket {
                        let _ = self.socket.set(socket);
                        // The download loop checks the socket before treating
                        // an empty read as EOF.
                        return Poll::Ready(Ok(()));
                    }
                }
                RawRead::Never => self.probe = false,
                RawRead::NotYet => {}
            }
        }
        Pin::new(&mut *self.meter).poll_read(cx, buf)
    }
}

impl AsyncWrite for VisionReadGate<'_> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut *self.meter).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut *self.meter).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut *self.meter).poll_shutdown(cx)
    }
}

pub(crate) async fn relay_vision(
    flow: &Flow,
    near: &TcpStream,
    meter: &mut Meter,
) -> Option<io::Result<()>> {
    if matches!(
        crate::vless::reality::raw_read(&mut *meter.stream),
        RawRead::Never
    ) {
        return None;
    }
    let _slot = permit()?;
    let pipe = Pipe::new().ok()?;
    let socket = OnceLock::new();
    let (mut reader, mut writer) = tokio::io::split(VisionReadGate {
        meter,
        socket: &socket,
        probe: true,
    });
    let up = async {
        let mut buf = vec![0; 8192];
        loop {
            match near.try_read(&mut buf) {
                Ok(0) => return writer.shutdown().await,
                Ok(n) => writer.write_all(&buf[..n]).await?,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    writer.flush().await?;
                    near.readable().await?;
                }
                Err(e) => return Err(e),
            }
        }
    };
    let down = async {
        let mut buf = vec![0; 8192];
        loop {
            let n = reader.read(&mut buf).await?;
            if let Some(socket) = socket.get() {
                tracing::debug!("Vision download splice active");
                return copy(socket, near, pipe, |n| flow.received(n)).await;
            }
            if n == 0 {
                return SockRef::from(near).shutdown(Shutdown::Write);
            }
            write(near, &buf[..n], |_| {}).await?;
        }
    };
    Some(tokio::try_join!(up, down).map(|_| ()))
}
