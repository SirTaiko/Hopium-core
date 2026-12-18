//! Byte-stream adapter for the existing proxy relays. The TUN driver owns
//! sequence numbers and timers. A relay owns an AsyncRead + AsyncWrite stream.
//! The two directions have independent byte limits. The in-order prefix of
//! a QUIC upload can be transferred as owned blocks within the receive limit.
use super::{upload::Upload, wire::Key};
use crate::meter::Meter;
use std::{
    io::{self, IoSlice},
    pin::Pin,
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
    task::{Context, Poll, Waker},
};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    sync::mpsc,
};

pub(super) type Budget = Arc<AtomicUsize>;

/// A single circular allocation with an initialized writable tail. Grow only
/// when the current allocation cannot hold the next write. Account capacity
/// against the device budget, including free space retained for retransmits.
pub(super) struct Queue {
    data: Vec<u8>,
    start: usize,
    used: usize,
    budget: Budget,
}
impl Queue {
    fn new(budget: Budget) -> Self {
        Self {
            data: Vec::new(),
            start: 0,
            used: 0,
            budget,
        }
    }
    pub fn len(&self) -> usize {
        self.used
    }
    pub fn reserve(&mut self, size: usize) -> io::Result<()> {
        if self.try_grow(size, 0)? {
            return Ok(());
        }
        Err(io::Error::new(
            io::ErrorKind::OutOfMemory,
            "TUN TCP byte budget exhausted",
        ))
    }
    // A competing stream can temporarily own the remaining device budget.
    // Distinguish that case from an actual allocator failure.
    fn try_grow(&mut self, size: usize, keep_free: usize) -> io::Result<bool> {
        if size <= self.data.len() {
            return Ok(true);
        }
        let capacity = size.next_power_of_two().max(512);
        let charge = capacity - self.data.len();
        if self
            .budget
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |b| {
                b.checked_sub(charge).filter(|left| *left >= keep_free)
            })
            .is_err()
        {
            return Ok(false);
        }
        if self.data.try_reserve_exact(charge).is_err() {
            self.budget.fetch_add(charge, Ordering::Relaxed);
            return Err(io::ErrorKind::OutOfMemory.into());
        }
        let old_capacity = self.data.len();
        self.data.resize(capacity, 0);
        // Capacity at least doubles, so the wrapped prefix fits entirely
        // in the new tail. The rest of the queue stays at its old offset.
        let wrapped = (self.start + self.used).saturating_sub(old_capacity);
        if wrapped != 0 {
            self.data.copy_within(..wrapped, old_capacity);
        }
        Ok(true)
    }
    pub fn release(&mut self) {
        let size = self.data.len();
        self.data = Vec::new();
        self.used = 0;
        self.start = 0;
        self.budget.fetch_add(size, Ordering::Relaxed);
    }
    pub fn truncate(&mut self, n: usize) {
        self.used = self.used.min(n);
    }
    pub fn discard(&mut self, n: usize) {
        debug_assert!(n <= self.used);
        self.used -= n;
        self.start = if self.used == 0 {
            0
        } else {
            (self.start + n) & (self.data.len() - 1)
        };
    }
    pub fn slices(&self, start: usize, len: usize) -> (&[u8], &[u8]) {
        debug_assert!(start + len <= self.used);
        if len == 0 {
            return (&[], &[]);
        }
        let first = (self.start + start) & (self.data.len() - 1);
        let count = (self.data.len() - first).min(len);
        (&self.data[first..first + count], &self.data[..len - count])
    }
    pub fn append(&mut self, bytes: &[u8]) {
        self.write_at(self.used, bytes);
    }

    /// Offsets are relative to the queue front. Receive tracks which gaps
    /// have been filled and only publishes the contiguous prefix to readers.
    pub fn write_at(&mut self, offset: usize, bytes: &[u8]) {
        debug_assert!(offset + bytes.len() <= self.data.len());
        debug_assert!(!bytes.is_empty());
        let start = (self.start + offset) & (self.data.len() - 1);
        let n = bytes.len().min(self.data.len() - start);
        self.data[start..start + n].copy_from_slice(&bytes[..n]);
        self.data[..bytes.len() - n].copy_from_slice(&bytes[n..]);
        self.used = self.used.max(offset + bytes.len());
    }
    // Use existing TX space first if the ring cannot grow. A full ring
    // already has data to ACK, so the stream can wait on its writer waker.
    fn writable(&mut self, requested: usize) -> io::Result<usize> {
        // A slow application can pin a full retransmit ring on every flow.
        // Keep the last 8 MiB of each device available for traffic in the
        // other direction and for the first 64 KiB of a short response.
        const SMALL: usize = 64 * 1024;
        const HEADROOM: usize = 8 * 1024 * 1024;
        let target = self.used + requested;
        let floor = if target > SMALL { HEADROOM } else { 0 };
        if !self.try_grow(target, floor)? {
            if target > SMALL && self.data.len() < SMALL {
                self.try_grow(SMALL, 0)?;
            }
            if self.data.is_empty() {
                // An empty new queue has no outstanding ACK to wake it.
                self.reserve(512)?;
            }
        }
        Ok(requested.min(self.data.len() - self.used))
    }
    fn spare(&mut self, limit: usize) -> io::Result<&mut [u8]> {
        let min = 8192.min(limit - self.used);
        if self.writable(min)? == 0 {
            return Ok(&mut []);
        }
        let offset = (self.start + self.used) & (self.data.len() - 1);
        let n = (self.data.len() - self.used)
            .min(self.data.len() - offset)
            .min(limit - self.used)
            .min(65536);
        Ok(&mut self.data[offset..offset + n])
    }
}
impl Drop for Queue {
    fn drop(&mut self) {
        self.budget.fetch_add(self.data.len(), Ordering::Relaxed);
    }
}

pub(super) struct Buffers {
    pub rx: Queue,
    pub(super) upload: Option<Box<Upload>>,
    /// Contiguous bytes in upload followed by the contiguous prefix of rx.
    /// Anything past this point in the ring can contain gaps.
    pub readable: usize,
    pub tx: Queue,
    pub rx_limit: usize,
    pub tx_limit: usize,
    pub eof: bool,
    pub shutdown: bool,
    pub dropped: bool,
    pub error: Option<io::ErrorKind>,
    pub reader: Option<Waker>,
    pub writer: Option<Waker>,
    pub notified: bool,
    pub notify_at: Option<usize>,
}
impl Buffers {
    pub fn new(rx_limit: usize, tx_limit: usize, budget: Budget) -> Self {
        Self {
            rx: Queue::new(budget.clone()),
            upload: None,
            tx: Queue::new(budget),
            readable: 0,
            rx_limit,
            tx_limit,
            eof: false,
            shutdown: false,
            dropped: false,
            error: None,
            reader: None,
            writer: None,
            notified: false,
            notify_at: None,
        }
    }

    pub(super) fn ring_prefix(&self) -> usize {
        self.readable - self.upload.as_ref().map_or(0, |u| u.len())
    }
    pub(super) fn reserve_rx(&mut self, size: usize) -> io::Result<bool> {
        if self.upload.is_some() {
            return self.rx.try_grow(size, 0);
        }
        self.rx.reserve(size)?;
        Ok(true)
    }
    pub(super) fn append_rx(&mut self, data: &[u8]) -> io::Result<bool> {
        // A nonempty ring may contain an older prefix or a gap. Never
        // move subsequent data in front of it.
        if self.rx.len() == 0
            && let Some(u) = &mut self.upload
            && u.push(data)?
        {
            // QUIC took the new prefix. No holes or older bytes remain in
            // the ring, so it need not retain a second bulk allocation.
            if self.rx.data.len() >= super::upload::BLOCK {
                self.rx.release();
            }
            return Ok(true);
        }
        if !self.reserve_rx(self.rx.len() + data.len())? {
            return Ok(false);
        }
        self.rx.append(data);
        Ok(true)
    }

    pub fn wake_reader(&mut self) {
        if let Some(w) = self.reader.take() {
            w.wake();
        }
    }
    pub fn wake_writer(&mut self) {
        if let Some(w) = self.writer.take() {
            w.wake();
        }
    }
    pub fn fail(&mut self, err: io::ErrorKind) {
        self.error = Some(err);
        self.readable = 0;
        self.upload = None;
        self.rx.release();
        self.tx.release();
        self.wake_reader();
        self.wake_writer();
    }
}

pub(super) type Shared = Arc<Mutex<Buffers>>;
pub(super) type Wake = (Key, u64);

pub(in crate::tun) struct Stream {
    pub(super) buffers: Shared,
    pub(super) wake: mpsc::UnboundedSender<Wake>,
    pub(super) id: Wake,
}
impl Stream {
    fn notify(&self, b: &mut Buffers) {
        // At most one outstanding notification per live stream. The generation
        // prevents a late wake from being applied to a reused 4-tuple.
        if !b.notified {
            b.notified = true;
            if self.wake.send(self.id).is_err() {
                b.fail(io::ErrorKind::ConnectionAborted);
            }
        }
    }

    fn consumed(&self, b: &mut Buffers, n: usize) {
        b.rx.discard(n);
        self.advance(b, n)
    }
    fn advance(&self, b: &mut Buffers, n: usize) {
        b.readable -= n;
        if b.eof && b.readable == 0 {
            b.upload = None;
            b.rx.release();
        }
        if b.notify_at.is_some_and(|target| b.readable <= target) {
            b.notify_at = None;
            self.notify(b);
        }
    }

    /// Hand a contiguous prefix to the transport directly. Keep unread bytes
    /// in place on Pending or a short write. Never hold a lock across await.
    fn upload(
        &self,
        cx: &mut Context<'_>,
        remote: &mut crate::engine::Stream,
        prefix: &mut bytes::BytesMut,
    ) -> Poll<io::Result<usize>> {
        if !prefix.is_empty() {
            use bytes::Buf;
            let n = std::task::ready!(Pin::new(remote).poll_write(cx, prefix))?;
            if n == 0 {
                return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
            }
            prefix.advance(n);
            if prefix.is_empty() {
                *prefix = bytes::BytesMut::new();
            }
            return Poll::Ready(Ok(n));
        }
        let mut b = self.buffers.lock().unwrap();
        if let Some(e) = b.error {
            return Poll::Ready(Err(e.into()));
        }
        if b.readable == 0 {
            if b.eof {
                return Poll::Ready(Ok(0));
            }
            register(&mut b.reader, cx);
            return Poll::Pending;
        }
        if let Some(upload) = &mut b.upload
            && upload.len() != 0
        {
            let send = Meter::quic_writer(remote)
                .ok_or_else(|| io::Error::other("TUN upload transport changed"))?;
            let n = std::task::ready!(upload.write(|chunk| send(cx, chunk)))?;
            self.advance(&mut b, n);
            return Poll::Ready(Ok(n));
        }
        let (data, _) = b.rx.slices(0, b.readable.min(32768));
        let n = std::task::ready!(Pin::new(remote).poll_write(cx, data))?;
        if n == 0 {
            return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
        }
        self.consumed(&mut b, n);
        Poll::Ready(Ok(n))
    }

    /// The transport reads straight into the retransmit queue. A zero-byte
    /// completed read queues FIN after all the previously accepted bytes.
    fn download<T: AsyncRead + Unpin>(
        &self,
        cx: &mut Context<'_>,
        remote: &mut T,
    ) -> Poll<io::Result<usize>> {
        let mut b = self.buffers.lock().unwrap();
        if let Some(e) = b.error {
            return Poll::Ready(Err(e.into()));
        }
        let limit = b.tx_limit;
        if b.tx.len() == limit {
            register(&mut b.writer, cx);
            return Poll::Pending;
        }
        let spare = b.tx.spare(limit)?;
        if spare.is_empty() {
            register(&mut b.writer, cx);
            return Poll::Pending;
        }
        let mut dst = ReadBuf::new(spare);
        std::task::ready!(Pin::new(remote).poll_read(cx, &mut dst))?;
        let n = dst.filled().len();
        b.tx.used += n;
        if n == 0 {
            b.shutdown = true;
        }
        self.notify(&mut b);
        Poll::Ready(Ok(n))
    }

    /// Duplex relay with independent half-closes. The initial sniff prefix
    /// has already been consumed from rx and must precede all later bytes.
    pub(in crate::tun) async fn relay(
        self,
        mut remote: crate::engine::Stream,
        mut prefix: bytes::BytesMut,
    ) -> io::Result<()> {
        if Meter::quic_writer(&mut remote).is_some() {
            let mut b = self.buffers.lock().unwrap();
            b.upload = Some(Box::new(Upload::new(b.rx.budget.clone())));
        }
        let mut dirty = false;
        let mut finishing = false;
        let mut upload_done = false;
        let mut download_done = false;
        std::future::poll_fn(|cx| {
            for _ in 0..16 {
                let mut progress = false;
                if !upload_done {
                    if !finishing {
                        match self.upload(cx, &mut remote, &mut prefix)? {
                            Poll::Ready(0) => finishing = true,
                            Poll::Ready(_) => {
                                dirty = true;
                                progress = true;
                            }
                            Poll::Pending if dirty => {
                                if Pin::new(&mut remote).poll_flush(cx)?.is_ready() {
                                    dirty = false;
                                }
                            }
                            Poll::Pending => {}
                        }
                    }
                    if finishing && Pin::new(&mut remote).poll_shutdown(cx)?.is_ready() {
                        upload_done = true;
                    }
                }
                if !download_done && let Poll::Ready(n) = self.download(cx, &mut remote)? {
                    download_done = n == 0;
                    progress = true;
                }
                if upload_done && download_done {
                    return Poll::Ready(Ok(()));
                }
                if !progress {
                    return Poll::Pending;
                }
            }
            // Avoid monopolizing a worker when both peers stay writable.
            cx.waker().wake_by_ref();
            Poll::Pending
        })
        .await
    }

    fn write_from<'a>(
        &self,
        cx: &mut Context<'_>,
        src: impl Iterator<Item = &'a [u8]>,
    ) -> Poll<io::Result<usize>> {
        let mut b = self.buffers.lock().unwrap();
        if let Some(err) = b.error {
            return Poll::Ready(Err(err.into()));
        }
        if b.shutdown {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        let mut wrote = 0;
        for slice in src {
            if slice.is_empty() {
                continue;
            }
            let used = b.tx.len();
            let requested = slice.len().min(b.tx_limit - used);
            let n = match b.tx.writable(requested) {
                Ok(n) => n,
                Err(_) if wrote != 0 => break,
                Err(e) => {
                    b.fail(e.kind());
                    self.notify(&mut b);
                    return Poll::Ready(Err(e));
                }
            };
            if n == 0 {
                if wrote != 0 {
                    break;
                }
                register(&mut b.writer, cx);
                return Poll::Pending;
            }
            b.tx.append(&slice[..n]);
            wrote += n;
            if n < slice.len() {
                break;
            }
        }
        if wrote > 0 {
            self.notify(&mut b);
        }
        Poll::Ready(Ok(wrote))
    }
}
fn register(slot: &mut Option<Waker>, cx: &Context<'_>) {
    if !slot.as_ref().is_some_and(|w| w.will_wake(cx.waker())) {
        *slot = Some(cx.waker().clone());
    }
}

impl AsyncRead for Stream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        dst: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let mut b = self.buffers.lock().unwrap();
        if dst.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        if let Some(e) = b.error {
            return Poll::Ready(Err(e.into()));
        }
        if b.readable == 0 {
            if b.eof {
                return Poll::Ready(Ok(()));
            }
            register(&mut b.reader, cx);
            return Poll::Pending;
        }
        let n = dst.remaining().min(b.readable);
        let (first, second) = b.rx.slices(0, n);
        dst.put_slice(first);
        dst.put_slice(second);
        self.consumed(&mut b, n);
        Poll::Ready(Ok(()))
    }
}
impl AsyncWrite for Stream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        src: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.write_from(cx, std::iter::once(src))
    }
    fn is_write_vectored(&self) -> bool {
        true
    }
    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        src: &[IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        self.write_from(cx, src.iter().map(|b| &b[..]))
    }
    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        // Bytes have already entered the bounded TCP send queue.
        Poll::Ready(
            self.buffers
                .lock()
                .unwrap()
                .error
                .map_or(Ok(()), |e| Err(e.into())),
        )
    }
    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        let mut b = self.buffers.lock().unwrap();
        if let Some(e) = b.error {
            return Poll::Ready(Err(e.into()));
        }
        if !b.shutdown {
            b.shutdown = true;
            self.notify(&mut b);
        }
        Poll::Ready(Ok(()))
    }
}
impl Drop for Stream {
    fn drop(&mut self) {
        let mut b = self.buffers.lock().unwrap();
        b.dropped = true;
        b.reader = None;
        b.writer = None;
        self.notify(&mut b);
    }
}
