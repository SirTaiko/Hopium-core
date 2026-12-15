//! Vision framing over an authenticated transport. Read and write modes are
//! independent. End keeps the carrier's TLS. Direct switches only after the
//! final padded frame has been completely received or flushed.
mod tls;

use super::{Command, Response, invalid};
use std::{
    io,
    pin::Pin,
    task::{Context, Poll, ready},
};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use xray_transport::BoxedTransportStream;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Default)]
#[repr(u8)]
enum Mode {
    #[default]
    Padded = 0,
    Tls = 1,
    Direct = 2,
}

#[derive(Default)]
struct Reader {
    mode: Mode,
    started: bool,
    frame: Vec<u8>,
    filled: usize,
    content: std::ops::Range<usize>,
}
impl Reader {
    // Never consume a byte from the next record. In particular there may be
    // raw TCP data immediately after the final byte of a Direct frame.
    fn fill(
        &mut self,
        stream: &mut BoxedTransportStream,
        cx: &mut Context<'_>,
        n: usize,
    ) -> Poll<io::Result<bool>> {
        if self.frame.len() < n {
            self.frame.resize(n, 0)
        }
        while self.filled < n {
            let mut buf = ReadBuf::new(&mut self.frame[self.filled..n]);
            ready!(Pin::new(&mut **stream).poll_read(cx, &mut buf))?;
            if buf.filled().is_empty() {
                if self.filled == 0 {
                    return Poll::Ready(Ok(false));
                }
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "incomplete Vision frame",
                )));
            }
            self.filled += buf.filled().len();
        }
        Poll::Ready(Ok(true))
    }
    fn next(
        &mut self,
        stream: &mut BoxedTransportStream,
        cx: &mut Context<'_>,
        user: &[u8; 16],
    ) -> Poll<io::Result<bool>> {
        if !ready!(self.fill(stream, cx, 5))? {
            return Poll::Ready(Ok(false));
        }
        // A peer may omit the first UUID. Once a frame has been accepted,
        // the five-byte header always starts at offset zero.
        let offset = if !self.started && self.frame[..5] == user[..5] {
            ready!(self.fill(stream, cx, 21))?;
            if &self.frame[..16] != user {
                return Poll::Ready(Err(invalid("invalid Vision prefix")));
            }
            16
        } else {
            0
        };
        let h = &self.frame[offset..offset + 5];
        let mode = match h[0] {
            0 => Mode::Padded,
            1 => Mode::Tls,
            2 => Mode::Direct,
            _ => return Poll::Ready(Err(invalid("unsupported Vision command"))),
        };
        let start = offset + 5;
        let end = start + usize::from(u16::from_be_bytes([h[1], h[2]]));
        let total = end + usize::from(u16::from_be_bytes([h[3], h[4]]));
        ready!(self.fill(stream, cx, total))?;
        self.content = start..end;
        self.filled = 0;
        self.started = true;
        self.mode = mode;
        Poll::Ready(Ok(true))
    }
    fn deliver(&mut self, out: &mut ReadBuf<'_>) {
        let n = out.remaining().min(self.content.len());
        let start = self.content.start;
        out.put_slice(&self.frame[start..start + n]);
        self.content.start += n;
        if self.content.is_empty() && self.mode != Mode::Padded {
            self.frame = Vec::new();
        }
    }
}

#[derive(Default)]
struct Writer {
    mode: Mode,
    frames: u8,
    pending: Vec<u8>,
    sent: usize,
    command_at: usize,
}
impl Writer {
    fn prepare(
        &mut self,
        user: &[u8; 16],
        mode: Mode,
        payload: &[u8],
        long: bool,
    ) -> io::Result<()> {
        let draw = getrandom::u32().map_err(|_| io::Error::other("Vision padding unavailable"))?;
        let pad = if long && payload.len() < 900 {
            900 - payload.len() + (draw % 500) as usize
        } else {
            (draw % 256) as usize
        };
        let frame = &mut self.pending;
        debug_assert!(frame.is_empty());
        frame.reserve(21 + payload.len() + pad);
        if self.frames == 0 {
            frame.extend_from_slice(user)
        }
        self.command_at = frame.len();
        frame.push(mode as u8);
        frame.extend_from_slice(&(payload.len() as u16).to_be_bytes());
        frame.extend_from_slice(&(pad as u16).to_be_bytes());
        frame.extend_from_slice(payload);
        frame.resize(frame.len() + pad, 0);
        self.frames = self.frames.saturating_add(1);
        self.mode = mode;
        Ok(())
    }
    fn peer_end(&mut self) {
        // A short write may have sent just a prefix of the UUID. The mode
        // cannot be changed after the command byte has left this writer.
        if self.mode == Mode::Direct && !self.pending.is_empty() && self.sent <= self.command_at {
            self.mode = Mode::Tls;
            self.pending[self.command_at] = Mode::Tls as u8;
        }
    }
    fn drain(
        &mut self,
        io: &mut BoxedTransportStream,
        cx: &mut Context<'_>,
    ) -> Poll<io::Result<()>> {
        if self.pending.is_empty() {
            return Poll::Ready(Ok(()));
        }
        while self.sent < self.pending.len() {
            let n = ready!(Pin::new(&mut **io).poll_write(cx, &self.pending[self.sent..]))?;
            if n == 0 {
                return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
            }
            self.sent += n;
        }
        if self.mode == Mode::Padded {
            self.pending.clear()
        } else {
            ready!(Pin::new(&mut **io).poll_flush(cx))?;
            self.pending = Vec::new();
        }
        self.sent = 0;
        Poll::Ready(Ok(()))
    }
}

pub(super) struct Vision {
    stream: BoxedTransportStream,
    response: Response,
    user: [u8; 16],
    client: bool,
    inspect: Option<Box<tls::Inspect>>,
    rx: Reader,
    tx: Writer,
}
impl Vision {
    pub(super) fn client(stream: BoxedTransportStream, user: [u8; 16], command: Command) -> Self {
        Self::new(stream, user, command, true)
    }

    #[cfg(any(feature = "vless-inbound", test))]
    pub(super) fn server(stream: BoxedTransportStream, user: [u8; 16], command: Command) -> Self {
        Self::new(stream, user, command, false)
    }

    fn new(stream: BoxedTransportStream, user: [u8; 16], command: Command, client: bool) -> Self {
        Self {
            stream,
            user,
            client,
            response: if client {
                Response::Version
            } else {
                Response::Done
            },
            inspect: (command == Command::Tcp).then(Box::default),
            rx: Default::default(),
            tx: Default::default(),
        }
    }
    #[cfg(target_os = "linux")]
    pub fn raw_read(&mut self) -> xray_transport::RawRead<'_> {
        use xray_transport::RawRead;
        match self.rx.mode {
            Mode::Tls => RawRead::Never,
            Mode::Direct if self.rx.content.is_empty() => self.stream.raw_read_direct(),
            _ => RawRead::NotYet,
        }
    }
}
impl AsyncRead for Vision {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        dst: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if dst.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        let s = self.get_mut();
        ready!(s.response.poll(&mut *s.stream, cx, true))?;
        for _ in 0..16 {
            if !s.rx.content.is_empty() {
                s.rx.deliver(dst);
                return Poll::Ready(Ok(()));
            }
            match s.rx.mode {
                Mode::Direct => return Pin::new(&mut *s.stream).poll_read_direct(cx, dst),
                Mode::Tls if s.client && dst.remaining() >= 64 * 1024 => {
                    return rustls::with_reality_batch(|| {
                        Pin::new(&mut *s.stream).poll_read(cx, dst)
                    });
                }
                Mode::Tls => return Pin::new(&mut *s.stream).poll_read(cx, dst),
                Mode::Padded => {}
            }
            if !ready!(s.rx.next(&mut s.stream, cx, &s.user))? {
                return Poll::Ready(Ok(()));
            }
            if s.rx.mode == Mode::Tls {
                s.stream.release_record_alignment();
                s.tx.peer_end();
                s.inspect = None;
            } else if let Some(tls) = &mut s.inspect
                && !tls.incoming(&s.rx.frame[s.rx.content.clone()], s.client)
            {
                s.inspect = None;
            }
            if s.rx.mode != Mode::Padded && s.rx.content.is_empty() {
                s.rx.frame = Vec::new()
            }
        }
        // A run of empty padding frames should not monopolize this worker.
        cx.waker().wake_by_ref();
        Poll::Pending
    }
}
impl AsyncWrite for Vision {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let s = self.get_mut();
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        ready!(s.tx.drain(&mut s.stream, cx))?;
        match s.tx.mode {
            Mode::Direct => return Pin::new(&mut *s.stream).poll_write_direct(cx, buf),
            Mode::Tls => return Pin::new(&mut *s.stream).poll_write(cx, buf),
            Mode::Padded => {}
        }
        let buf = &buf[..buf.len().min(16384)];
        let mut n = buf.len();
        let mut mode = Mode::Padded;
        if let Some(tls) = &mut s.inspect {
            match tls.outgoing(buf, s.client) {
                Ok((size, direct)) => {
                    n = size;
                    if direct {
                        mode = Mode::Direct
                    }
                }
                Err(()) => s.inspect = None,
            }
        }
        if mode == Mode::Padded
            && (s.rx.mode == Mode::Tls
                || (s.inspect.is_none() && s.tx.frames >= 6)
                || s.tx.frames >= 63)
        {
            mode = Mode::Tls;
        }
        s.tx.prepare(&s.user, mode, &buf[..n], s.inspect.is_some())?;
        if mode != Mode::Padded {
            s.inspect = None
        }
        // From here the frame belongs to the stream. Never ask the caller
        // to repeat bytes after accepting them into the write buffer.
        if let Poll::Ready(Err(e)) = s.tx.drain(&mut s.stream, cx) {
            return Poll::Ready(Err(e));
        }
        Poll::Ready(Ok(n))
    }
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let s = self.get_mut();
        ready!(s.tx.drain(&mut s.stream, cx))?;
        if s.tx.mode == Mode::Direct {
            Pin::new(&mut *s.stream).poll_flush_direct(cx)
        } else {
            Pin::new(&mut *s.stream).poll_flush(cx)
        }
    }
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let s = self.get_mut();
        ready!(s.tx.drain(&mut s.stream, cx))?;
        if s.tx.mode == Mode::Direct {
            Pin::new(&mut *s.stream).poll_shutdown_direct(cx)
        } else {
            Pin::new(&mut *s.stream).poll_shutdown(cx)
        }
    }
}

#[cfg(test)]
mod tests;
