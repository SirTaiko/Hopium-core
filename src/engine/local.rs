// Keep local queues small until multiple live producers have crossed
// the payload threshold. No extra FD and no detached tuning task.
use super::{Meter, TcpStream, enable_local_hy2_batches, tune_hy2_local_producer};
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

pub(super) struct Producer<T, F> {
    inner: T,
    busy: F,
    applied: bool,
}

impl<T, F> Producer<T, F> {
    pub(super) fn new(inner: T, busy: F) -> Self {
        Self {
            inner,
            busy,
            applied: false,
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
        let wanted = (this.busy)();
        if wanted != this.applied {
            if let Some(tcp) = this.inner.socket() {
                if wanted {
                    let _ = enable_local_hy2_batches(tcp);
                } else {
                    tune_hy2_local_producer(tcp);
                }
            }
            this.applied = wanted;
        }
        Pin::new(&mut this.inner).poll_read(cx, buf)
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
