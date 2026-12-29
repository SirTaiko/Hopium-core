// Keep local queues small until multiple live producers have crossed
// the payload threshold. No extra FD and no detached tuning task.
#[cfg(feature = "hysteria2-inbound")]
use super::Meter;
use super::{TcpStream, enable_local_hy2_batches, tune_hy2_local_producer};
use crate::sniff::Replay;
use std::{
    io::{self, IoSlice},
    pin::Pin,
    task::{Context, Poll},
};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

pub(super) trait Socket {
    fn socket(&self) -> Option<&TcpStream>;
}

impl Socket for Replay<tokio::net::tcp::ReadHalf<'_>> {
    fn socket(&self) -> Option<&TcpStream> {
        Some(self.read_socket())
    }
}
#[cfg(feature = "hysteria2-inbound")]
impl Socket for &mut Meter {
    fn socket(&self) -> Option<&TcpStream> {
        (&*self.stream as &dyn std::any::Any).downcast_ref::<TcpStream>()
    }
}

// A shared client route must not lock every accepted TCP socket to
// a small receive buffer. Leave autotuning alone for short producers
// and sample infrequently only while the whole group is busy.
const POOLED_WARMUP: usize = 256 * 1024;
const POOLED_RECHECK: usize = 1024 * 1024;
const POOLED_RCVBUF: usize = 512 * 1024;

enum Tuning {
    Local { active: bool },
    Pooled { left: usize },
    Finished,
}

impl Tuning {
    fn before_read<'a>(&mut self, busy: bool, socket: impl FnOnce() -> Option<&'a TcpStream>) {
        match self {
            Self::Local { active } if *active != busy => {
                if let Some(tcp) = socket() {
                    if busy {
                        let _ = enable_local_hy2_batches(tcp);
                    } else {
                        tune_hy2_local_producer(tcp);
                    }
                }
                *active = busy;
            }
            Self::Pooled { left: 0 } if busy => {
                let Some(tcp) = socket() else {
                    *self = Self::Finished;
                    return;
                };
                let socket = socket2::SockRef::from(tcp);
                // Linux reports twice the requested SO_RCVBUF. Setting
                // the option disables growth for the life of this socket.
                match socket.recv_buffer_size() {
                    Ok(size) if size <= 2 * POOLED_RCVBUF => {
                        *self = Self::Pooled {
                            left: POOLED_RECHECK,
                        };
                    }
                    Ok(_) => {
                        let _ = socket.set_recv_buffer_size(POOLED_RCVBUF);
                        *self = Self::Finished;
                    }
                    Err(_) => *self = Self::Finished,
                }
            }
            _ => {}
        }
    }

    fn consumed(&mut self, n: usize) {
        if let Self::Pooled { left } = self {
            *left = left.saturating_sub(n);
        }
    }
}

pub(super) struct Producer<T, F> {
    inner: T,
    busy: F,
    tuning: Tuning,
}

impl<T, F> Producer<T, F> {
    pub(super) fn pooled(inner: T, busy: F) -> Self {
        Self {
            inner,
            busy,
            tuning: Tuning::Pooled {
                left: POOLED_WARMUP,
            },
        }
    }

    pub(super) fn new(inner: T, busy: F) -> Self {
        Self {
            inner,
            busy,
            tuning: Tuning::Local { active: false },
        }
    }
}

impl<T: Socket + AsyncRead + Unpin, F: Fn() -> bool + Unpin> AsyncRead for Producer<T, F> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        this.tuning
            .before_read((this.busy)(), || this.inner.socket());
        let start = buf.filled().len();
        let result = Pin::new(&mut this.inner).poll_read(cx, buf);
        this.tuning.consumed(buf.filled().len() - start);
        result
    }
}

impl<T: AsyncWrite + Unpin, F: Unpin> AsyncWrite for Producer<T, F> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().inner).poll_write(cx, buf)
    }
    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().inner).poll_write_vectored(cx, buf)
    }
    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }
}

#[cfg(test)]
#[tokio::test]
async fn local_queue_follows_activity_without_replaying_or_losing_bytes() -> io::Result<()> {
    use std::sync::atomic::{AtomicBool, Ordering};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let (mut client, (mut tcp, _)) = tokio::try_join!(
        TcpStream::connect(listener.local_addr()?),
        listener.accept()
    )?;
    tune_hy2_local_producer(&tcp);
    let initial = socket2::SockRef::from(&tcp).recv_buffer_size()?;
    let (r, _) = tcp.split();
    let on = AtomicBool::new(false);
    let mut input = Producer::new(Replay::new(r, bytes::BytesMut::new()), || {
        on.load(Ordering::Acquire)
    });
    for (index, wanted) in [false, true, true, false].into_iter().enumerate() {
        on.store(wanted, Ordering::Release);
        client.write_all(&[index as u8; 32]).await?;
        let mut got = [0; 32];
        input.read_exact(&mut got).await?;
        assert_eq!(got, [index as u8; 32]);
        let actual = socket2::SockRef::from(input.inner.read_socket()).recv_buffer_size()?;
        if wanted && initial >= 128 * 1024 {
            assert!(actual >= initial);
        } else {
            assert_eq!(actual, initial);
        }
    }
    client.shutdown().await?;
    assert_eq!(input.read(&mut [0]).await?, 0);
    Ok(())
}

#[cfg(test)]
#[tokio::test]
async fn pooled_reader_limits_only_an_oversized_busy_loopback_after_warmup() -> io::Result<()> {
    use std::cell::Cell;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let (mut client, (mut tcp, _)) = tokio::try_join!(
        TcpStream::connect(listener.local_addr()?),
        listener.accept()
    )?;
    socket2::SockRef::from(&tcp).set_recv_buffer_size(8192)?;
    let active = Cell::new(true);
    let prefix = bytes::BytesMut::from(vec![0x31; POOLED_WARMUP + POOLED_RECHECK + 3].as_slice());
    let (r, _) = tcp.split();
    let mut input = Producer::pooled(Replay::new(r, prefix), || active.get());
    let small = socket2::SockRef::from(input.inner.read_socket()).recv_buffer_size()?;
    let mut warm = vec![0; POOLED_WARMUP];
    input.read_exact(&mut warm).await?;
    assert!(warm.iter().all(|n| *n == 0x31));
    assert_eq!(
        socket2::SockRef::from(input.inner.read_socket()).recv_buffer_size()?,
        small
    );
    assert!(matches!(input.tuning, Tuning::Pooled { left: 0 }));
    // Do not grow a small socket. A fresh check must require actual data.
    assert_eq!(input.read_u8().await?, 0x31);
    assert_eq!(
        socket2::SockRef::from(input.inner.read_socket()).recv_buffer_size()?,
        small
    );
    assert!(matches!(input.tuning,Tuning::Pooled{left} if left==POOLED_RECHECK-1));
    socket2::SockRef::from(input.inner.read_socket()).set_recv_buffer_size(4 * POOLED_RCVBUF)?;
    let before = socket2::SockRef::from(input.inner.read_socket()).recv_buffer_size()?;
    let mut follow = vec![0; POOLED_RECHECK - 1];
    input.read_exact(&mut follow).await?;
    assert!(follow.iter().all(|n| *n == 0x31));
    active.set(false);
    assert_eq!(input.read_u8().await?, 0x31);
    assert_eq!(
        socket2::SockRef::from(input.inner.read_socket()).recv_buffer_size()?,
        before
    );
    active.set(true);
    assert_eq!(input.read_u8().await?, 0x31);
    let after = socket2::SockRef::from(input.inner.read_socket()).recv_buffer_size()?;
    if before > 2 * POOLED_RCVBUF {
        assert!(after <= 2 * POOLED_RCVBUF);
        assert!(matches!(input.tuning, Tuning::Finished));
    } else {
        assert_eq!(after, before);
    }
    active.set(false);
    assert_eq!(input.read_u8().await?, 0x31);
    client.write_all(&[0x5c]).await?;
    client.shutdown().await?;
    assert_eq!(input.read_u8().await?, 0x5c);
    assert_eq!(input.read(&mut [0]).await?, 0);
    assert_eq!(
        socket2::SockRef::from(input.inner.read_socket()).recv_buffer_size()?,
        after
    );
    Ok(())
}
