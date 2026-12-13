//! One TLS record at a time: after Vision's Direct frame the next bytes belong to the socket.
use rustls::ServerConnection;
use std::{
    io::{self, Read, Write},
    pin::Pin,
    task::{Context, Poll, ready},
};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    net::TcpStream,
};

pub struct Session {
    socket: TcpStream,
    tls: ServerConnection,
    record: Vec<u8>,
    filled: usize,
    write: Vec<u8>,
    offset: usize,
    closing: bool,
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
            record: vec![0; 5],
            filled: 0,
            write: Vec::new(),
            offset: 0,
            closing: false,
        }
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
    fn flush_wire(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while self.tls.wants_write() {
            if self.tls.write_tls(&mut self.write)? == 0 {
                return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
            }
        }
        while self.offset < self.write.len() {
            let n = ready!(Pin::new(&mut self.socket).poll_write(cx, &self.write[self.offset..]))?;
            if n == 0 {
                return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
            }
            self.offset += n;
        }
        self.write.clear();
        self.offset = 0;
        Poll::Ready(Ok(()))
    }
    /// Borrow the socket only at a drained record boundary after Vision
    /// has switched its read direction to Direct.
    #[cfg(target_os = "linux")]
    pub fn direct_reader(&self) -> Option<&TcpStream> {
        (self.filled == 0 && !self.tls.is_handshaking() && self.tls.wants_read())
            .then_some(&self.socket)
    }

    pub fn raw_read(
        &mut self,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.filled != 0 {
            return Poll::Ready(Err(super::invalid(
                "partial encrypted record at Vision transition",
            )));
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
        loop {
            match self.tls.reader().read(buf.initialize_unfilled()) {
                Ok(n) => {
                    buf.advance(n);
                    return Poll::Ready(Ok(()));
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
                Err(e) => return Poll::Ready(Err(e)),
            }
            ready!(self.flush_wire(cx))?;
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
        let n = self.tls.writer().write(&b[..b.len().min(16384)])?;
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
