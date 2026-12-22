//! While Vision can still switch to Direct the next byte may belong to raw
//! TCP. Only End releases record alignment, independently of the write side.
use rustls::ServerConnection;
use std::{
    io::{self, Read, Write},
    pin::Pin,
    sync::Arc,
    task::{Context, Poll, Wake, Waker, ready},
};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    net::TcpStream,
};

const WIRE_BATCH: usize = 64 * 1024;
const WRITE_BATCH: usize = 32 * 1024;
const MAX_FEEDS: usize = 32;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Receive {
    RecordAligned,
    TlsBuffered,
}

// TcpStream only keeps the last write waker. A read may opportunistically
// flush a TLS record while another task owns the write half. Wake both if
// either of those operations is cancelled before the socket becomes ready.
struct FlushWake(Waker, Waker);

impl Wake for FlushWake {
    fn wake(self: Arc<Self>) {
        self.0.wake_by_ref();
        self.1.wake_by_ref();
    }
}

pub struct Session {
    socket: TcpStream,
    tls: ServerConnection,
    receive: Receive,
    record: Vec<u8>,
    consumed: usize,
    filled: usize,
    deferred_error: Option<io::Error>,
    write: Vec<u8>,
    offset: usize,
    closing: bool,
    writer: Option<Waker>,
}
impl Session {
    /// Control Nagle's algorithm on the authenticated TCP connection.
    pub fn set_nodelay(&self, nodelay: bool) -> io::Result<()> {
        self.socket.set_nodelay(nodelay)
    }

    pub(crate) fn new(socket: TcpStream, tls: ServerConnection) -> Self {
        Self {
            socket,
            tls,
            receive: Receive::RecordAligned,
            record: vec![0; 5],
            consumed: 0,
            filled: 0,
            deferred_error: None,
            write: Vec::new(),
            offset: 0,
            closing: false,
            writer: None,
        }
    }

    /// Irreversible for this direction. Call only once Vision has received
    /// the complete End frame, including its padding. Keep any partial wire
    /// record and any plaintext rustls still owes the reader.
    pub fn release_record_alignment(&mut self) {
        self.receive = Receive::TlsBuffered;
    }

    pub(crate) async fn finish(&mut self) -> io::Result<()> {
        std::future::poll_fn(|cx| {
            while self.tls.is_handshaking() {
                ready!(self.flush_wire(cx))?;
                if !ready!(self.receive_record(cx))? {
                    return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()));
                }
            }
            self.flush_wire(cx)
        })
        .await
    }
    fn receive_record(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<bool>> {
        loop {
            let mut input = ReadBuf::new(&mut self.record[self.filled..]);
            ready!(Pin::new(&mut self.socket).poll_read(cx, &mut input))?;
            if input.filled().is_empty() {
                if self.filled != 0 {
                    return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()));
                }
                self.tls.read_tls(&mut io::empty())?;
                return Poll::Ready(Ok(false));
            }
            self.filled += input.filled().len();
            if self.filled < self.record.len() {
                continue;
            }
            if self.record.len() == 5 {
                let size = usize::from(u16::from_be_bytes([self.record[3], self.record[4]]));
                if size > 18432 {
                    return Poll::Ready(Err(super::invalid("oversized TLS record")));
                }
                if size != 0 {
                    self.record.resize(5 + size, 0);
                    continue;
                }
            }
            super::feed(&mut self.tls, &self.record)?;
            self.record.truncate(5);
            self.filled = 0;
            return Poll::Ready(Ok(true));
        }
    }
    // Feed rustls only after draining its plaintext. It accepts a prefix
    // of our input and enforces the TLS record and handshake limits itself.
    fn receive_buffered(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.consumed == self.filled {
            self.flush_for_read(cx)?;
            self.record.resize(WIRE_BATCH, 0);
            let mut input = ReadBuf::new(&mut self.record);
            ready!(Pin::new(&mut self.socket).poll_read(cx, &mut input))?;
            self.consumed = 0;
            self.filled = input.filled().len();
            if self.filled == 0 {
                self.tls.read_tls(&mut io::empty())?;
                return Poll::Ready(Ok(()));
            }
        }
        let n = self
            .tls
            .read_tls(&mut &self.record[self.consumed..self.filled])?;
        if n == 0 {
            return Poll::Ready(Err(super::invalid("TLS record read stalled")));
        }
        self.consumed += n;
        self.tls
            .process_new_packets()
            .map_err(|_| super::invalid("TLS record rejected"))?;
        Poll::Ready(Ok(()))
    }

    fn poll_buffered(
        &mut self,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let before = buf.filled().len();
        for _ in 0..MAX_FEEDS {
            // Never call read_tls on a full plaintext buffer. In particular
            // small consumers can leave both plaintext and ciphertext here.
            match self.tls.reader().read(buf.initialize_unfilled()) {
                Ok(0) => return Poll::Ready(Ok(())),
                Ok(n) => {
                    buf.advance(n);
                    if buf.remaining() == 0 || self.consumed == self.filled {
                        return Poll::Ready(Ok(()));
                    }
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
                Err(e) => return Poll::Ready(Err(e)),
            }
            if self.consumed == self.filled && buf.filled().len() != before {
                return Poll::Ready(Ok(()));
            }
            ready!(self.receive_buffered(cx))?;
        }
        if buf.filled().len() != before {
            return Poll::Ready(Ok(()));
        }
        cx.waker().wake_by_ref();
        Poll::Pending
    }

    // After the handshake, read readiness is independent of send pressure.
    // Keep an incomplete record and its offset for the next flush.
    fn flush_for_read(&mut self, cx: &mut Context<'_>) -> io::Result<()> {
        if self.write.is_empty() && !self.tls.wants_write() {
            return Ok(());
        }
        let result = match &self.writer {
            Some(w) if !w.will_wake(cx.waker()) => {
                let both = Waker::from(Arc::new(FlushWake(w.clone(), cx.waker().clone())));
                self.drain_wire(&mut Context::from_waker(&both))
            }
            _ => self.drain_wire(cx),
        };
        if let Poll::Ready(r) = result {
            if let Some(w) = self.writer.take() {
                w.wake();
            }
            r?;
        }
        Ok(())
    }

    fn flush_wire(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let result = self.drain_wire(cx);
        self.writer = result.is_pending().then(|| cx.waker().clone());
        result
    }

    fn drain_wire(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        loop {
            while self.offset < self.write.len() {
                let n =
                    ready!(Pin::new(&mut self.socket).poll_write(cx, &self.write[self.offset..]))?;
                if n == 0 {
                    return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
                }
                self.offset += n;
            }
            self.write.clear();
            self.offset = 0;
            // Do not append further control records to a blocked write.
            if !self.tls.wants_write() {
                return Poll::Ready(Ok(()));
            }
            if self.tls.write_tls(&mut self.write)? == 0 {
                return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
            }
        }
    }
    /// Borrow the socket only at a drained record boundary after Vision
    /// has switched its read direction to Direct.
    #[cfg(target_os = "linux")]
    pub fn direct_reader(&self) -> Option<&TcpStream> {
        (self.receive == Receive::RecordAligned
            && self.filled == 0
            && !self.tls.is_handshaking()
            && self.tls.wants_read())
        .then_some(&self.socket)
    }

    pub fn raw_read(
        &mut self,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.receive != Receive::RecordAligned || self.filled != 0 {
            return Poll::Ready(Err(super::invalid(
                "unaligned encrypted data at Vision transition",
            )));
        }
        if !self.tls.wants_read() {
            let n = self.tls.reader().read(buf.initialize_unfilled())?;
            buf.advance(n);
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut self.socket).poll_read(cx, buf)
    }
    pub fn raw_write(&mut self, cx: &mut Context<'_>, b: &[u8]) -> Poll<io::Result<usize>> {
        ready!(self.flush_wire(cx))?;
        Pin::new(&mut self.socket).poll_write(cx, b)
    }
    pub fn raw_shutdown(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        ready!(self.flush_wire(cx))?;
        Pin::new(&mut self.socket).poll_shutdown(cx)
    }
}
impl AsyncRead for Session {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        if self.receive == Receive::TlsBuffered {
            let before = buf.filled().len();
            let result = match self.deferred_error.take() {
                Some(e) => Poll::Ready(Err(e)),
                None => self.poll_buffered(cx, buf),
            };
            if let Poll::Ready(Err(e)) = result {
                // One process_new_packets call can authenticate an earlier
                // record and reject the next. Drain only the plaintext rustls
                // has already accepted, without consuming any further input.
                if let Ok(n) = self.tls.reader().read(buf.initialize_unfilled()) {
                    buf.advance(n);
                }
                if buf.filled().len() == before {
                    return Poll::Ready(Err(e));
                }
                self.deferred_error = Some(e);
                return Poll::Ready(Ok(()));
            }
            return result;
        }
        loop {
            match self.tls.reader().read(buf.initialize_unfilled()) {
                Ok(n) => {
                    buf.advance(n);
                    return Poll::Ready(Ok(()));
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
                Err(e) => return Poll::Ready(Err(e)),
            }
            self.flush_for_read(cx)?;
            ready!(self.receive_record(cx))?;
        }
    }
}
impl AsyncWrite for Session {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        b: &[u8],
    ) -> Poll<io::Result<usize>> {
        ready!(self.flush_wire(cx))?;
        // Let rustls frame up to two already available records together.
        // Always try to flush now, even for a one-byte response.
        let n = self.tls.writer().write(&b[..b.len().min(WRITE_BATCH)])?;
        if let Poll::Ready(Err(error)) = self.flush_wire(cx) {
            return Poll::Ready(Err(error));
        }
        Poll::Ready(Ok(n))
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.flush_wire(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if !self.closing {
            self.tls.send_close_notify();
            self.closing = true;
        }
        self.raw_shutdown(cx)
    }
}

#[cfg(test)]
mod tests;
