use crate::engine::Stream;
use std::{
    io,
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    task::{Context, Poll},
};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

#[derive(Default)]
pub(crate) struct Counters {
    tx: AtomicU64,
    rx: AtomicU64,
}
impl Counters {
    pub fn bytes(&self) -> (u64, u64) {
        (
            self.tx.load(Ordering::Relaxed),
            self.rx.load(Ordering::Relaxed),
        )
    }
    pub fn sent(&self, n: usize) {
        self.tx.fetch_add(n as u64, Ordering::Relaxed);
    }
    pub fn received(&self, n: usize) {
        self.rx.fetch_add(n as u64, Ordering::Relaxed);
    }
}
pub(crate) struct Meter {
    pub stream: Stream,
    pub totals: Arc<Counters>,
    pub session: Arc<Counters>,
}
#[cfg(feature = "tun")]
impl Meter {
    /// The owned path bypasses poll_write. Account only bytes that QUIC
    /// accepted, including short writes, once per successful call.
    pub fn quic_writer(
        stream: &mut Stream,
    ) -> Option<impl FnOnce(&mut Context<'_>, &mut bytes::Bytes) -> Poll<io::Result<usize>> + '_>
    {
        use std::any::Any;
        let Self {
            stream,
            totals,
            session,
        } = (&mut **stream as &mut dyn Any).downcast_mut::<Self>()?;
        let quic = (&mut **stream as &mut dyn Any).downcast_mut::<hopium_hysteria2::Stream>()?;
        Some(move |cx: &mut Context<'_>, chunk: &mut bytes::Bytes| {
            // The pinned netstack seals uploads into blocks of at most
            // 16 KiB. A partially consumed block still owns that storage.
            const UPLOAD_BLOCK: usize = 16 * 1024;
            let n = std::task::ready!(quic.poll_write_bounded_chunk(cx, chunk, UPLOAD_BLOCK))?;
            totals.sent(n);
            session.sent(n);
            Poll::Ready(Ok(n))
        })
    }
}
impl AsyncRead for Meter {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let before = buf.filled().len();
        let r = Pin::new(&mut self.stream).poll_read(cx, buf);
        let bytes = buf.filled().len() - before;
        if bytes != 0 {
            self.totals.received(bytes);
            self.session.received(bytes);
        }
        r
    }
}
impl AsyncWrite for Meter {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let r = Pin::new(&mut self.stream).poll_write(cx, buf);
        if let Poll::Ready(Ok(n)) = r {
            self.totals.sent(n);
            self.session.sent(n);
        }
        r
    }
    fn is_write_vectored(&self) -> bool {
        self.stream.is_write_vectored()
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let r = Pin::new(&mut self.stream).poll_write_vectored(cx, bufs);
        if let Poll::Ready(Ok(n)) = r {
            self.totals.sent(n);
            self.session.sent(n);
        }
        r
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }
}
