//! Native HTTP/3 authentication and TCP/UDP proxying over Hysteria 2.
//! Uses the host's Tokio runtime. Callers own routing and destination sockets.
mod bbr;
mod client;
mod congestion;
mod credit;
#[doc(hidden)]
pub mod diagnostics;
#[cfg(target_os = "linux")]
mod relay;
#[cfg(any(feature = "server", target_os = "linux", windows))]
mod send_window;
#[cfg(feature = "server")]
mod server;
#[cfg(target_os = "linux")]
mod socket_buffer;
mod udp;
#[cfg(any(windows, test))]
mod windows_timer;
mod wire;
#[cfg(windows)]
pub use windows_timer::with_windows_upload_timer;

pub use bbr::Profile as BbrProfile;
pub use client::{Client, ClientConfig, TcpReservation};
pub use congestion::CongestionControl;
#[cfg(any(target_os = "linux", windows))]
pub use credit::UploadGroup;
#[cfg(feature = "server")]
pub use server::{Request, Server, ServerConfig, ServerLimits, TcpRequest};
#[cfg(all(feature = "server", target_os = "linux"))]
pub use server::{UdpIntake, UdpReceiver};
pub use udp::UdpSession;

use quinn::{RecvStream, SendStream};
use std::{
    future::Future,
    io,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll, Waker},
    time::Duration,
};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

const DEADLINE: Duration = Duration::from_secs(10);
const STREAM_RECEIVE_WINDOW: u32 = 8 * 1024 * 1024;
const CONNECTION_RECEIVE_WINDOW: u32 = 32 * 1024 * 1024;
const CONNECTION_SEND_WINDOW: u64 = 16 * 1024 * 1024;

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

async fn deadline<T>(timer: &'static str, f: impl Future<Output = io::Result<T>>) -> io::Result<T> {
    tokio::time::timeout(DEADLINE, f).await.map_err(|_| {
        diagnostics::expired(timer);
        io::Error::new(io::ErrorKind::TimedOut, "Hysteria2 handshake deadline")
    })?
}

// ring is the selected provider for ordinary QUIC TLS; this profile does not offer hybrid KEMs.
#[allow(deprecated, reason = "explicit non-PQ provider for this QUIC backend")]
fn crypto_provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

fn receive_credit(bytes: u32) -> io::Result<u32> {
    if !(256 * 1024..=CONNECTION_RECEIVE_WINDOW).contains(&bytes) {
        return Err(invalid(
            "expected a QUIC receive window of 256 KiB to 32 MiB",
        ));
    }
    Ok(bytes)
}

fn transport(rate: Arc<congestion::Rate>, stream_window: u32) -> quinn::TransportConfig {
    let mut transport = quinn::TransportConfig::default();
    // At 300 Mbit/s and 170 ms RTT a single stream needs about 6.1 MiB
    // of in-flight data. Quinn allocates receive buffers as data arrives.
    // The connection window bounds the aggregate across multiplexed streams.
    transport
        .max_concurrent_bidi_streams(64u32.into())
        .max_concurrent_uni_streams(8u32.into())
        .receive_window(CONNECTION_RECEIVE_WINDOW.into())
        .stream_receive_window(stream_window.into())
        .send_window(CONNECTION_SEND_WINDOW)
        .datagram_receive_buffer_size(Some(256 * 1024))
        .datagram_send_buffer_size(256 * 1024)
        .congestion_controller_factory(rate);
    transport
}

fn valid_password(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 2048
        && value.trim() == value
        && value.bytes().all(|b| (0x20..=0x7e).contains(&b))
}

/// Bidirectional stream. Shutting down the writer sends QUIC FIN and preserves the reader.
pub struct Stream {
    send: SendStream,
    recv: Receive,
    _client: Option<client::TcpLease>,
    credit: Option<credit::Writer>,
    #[cfg(all(feature = "server", target_os = "linux"))]
    inbound_streams: Option<Arc<server::ActivePeer>>,
}

impl Stream {
    fn prepare_fin(credit: &mut Option<credit::Writer>, _client: Option<&client::Lifetime>) {
        // A cancelled pending write may still be queued on the group. The
        // read half can outlive FIN. Sent payload keeps its own permits.
        *credit = None;
        #[cfg(any(target_os = "linux", windows))]
        Self::writer_waiting(_client, None, false);
    }

    #[cfg(any(target_os = "linux", windows))]
    fn writer_waiting(
        client: Option<&client::Lifetime>,
        credit: Option<&credit::Writer>,
        pending: bool,
    ) {
        if let Some(window) = client.and_then(|c| c.upload.as_ref()) {
            // Only transport backpressure should trigger Quinn's refill batch.
            let waiting_for_pool = credit.is_some_and(credit::Writer::waiting_for_credit);
            window.writer_waiting(pending && !waiting_for_pool);
        }
    }

    fn track_write(&mut self, cx: &Context<'_>, pending: bool) {
        #[cfg(any(target_os = "linux", windows))]
        Self::writer_waiting(self._client.as_deref(), self.credit.as_ref(), pending);
        if let Receive::Opening { blocked, .. } = &mut self.recv {
            // A pool wait already owns the writer's waker. Only retain a
            // transport waiter, and only until confirmation, progress or FIN.
            if pending
                && !self
                    .credit
                    .as_ref()
                    .is_some_and(credit::Writer::waiting_for_credit)
            {
                match blocked {
                    Some(w) => w.clone_from(cx.waker()),
                    None => *blocked = Some(cx.waker().clone()),
                }
            } else {
                *blocked = None;
            }
        }
    }

    fn failed_confirmation(&mut self) {
        #[cfg(any(target_os = "linux", windows))]
        Self::writer_waiting(self._client.as_deref(), None, false);
        // A cancelled fast-open write can leave a partial pool grant behind.
        // The read half may observe rejection before the writer is polled.
        if let Some(writer) = self.credit.as_mut().and_then(credit::Writer::release_wait) {
            writer.wake();
        }
    }

    #[cfg(windows)]
    fn uploaded(&self, n: usize) {
        if self._client.as_ref().is_some_and(|c| c.long_upload) {
            windows_timer::upload(n);
        }
    }

    /// Enqueue an owned prefix for retransmission. On Pending or error the
    /// chunk is unchanged. On success it contains only the unsent suffix.
    /// When a shared byte budget is active, copy the accepted prefix of
    /// unknown backing storage so a short view cannot pin an entire file.
    pub fn poll_write_chunk(
        &mut self,
        cx: &mut Context<'_>,
        chunk: &mut bytes::Bytes,
    ) -> Poll<io::Result<usize>> {
        self.poll_write_bounded_chunk(cx, chunk, usize::MAX)
    }

    /// Like `poll_write_chunk`, but the producer knows an upper bound on
    /// the size of the original allocation behind this view. The bound
    /// must include any consumed prefix. Pass `usize::MAX` if unknown.
    #[doc(hidden)]
    pub fn poll_write_bounded_chunk(
        &mut self,
        cx: &mut Context<'_>,
        chunk: &mut bytes::Bytes,
        allocation: usize,
    ) -> Poll<io::Result<usize>> {
        if matches!(self.recv, Receive::Failed) {
            return Poll::Ready(Err(io::ErrorKind::ConnectionAborted.into()));
        }
        if chunk.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let poll = credit::poll_chunk(
            cx,
            &mut self.send,
            &mut self.credit,
            chunk,
            allocation,
            false,
        );
        self.track_write(cx, poll.is_pending());
        let written = std::task::ready!(poll)?;
        #[cfg(windows)]
        self.uploaded(written);
        Poll::Ready(Ok(written))
    }
}

// Never expose a TCPResponse or its padding to a caller. The pending
// acknowledgement lives in the stream so cancelling a read does not restart
// parsing, and dropping the stream also drops the pending receive half.
enum Receive {
    Ready(RecvStream),
    Opening {
        confirmation: Pin<Box<dyn Future<Output = io::Result<RecvStream>> + Send + Sync>>,
        blocked: Option<Waker>,
    },
    Failed,
}

impl Receive {
    fn clear_writer(&mut self) {
        if let Self::Opening { blocked, .. } = self {
            *blocked = None;
        }
    }

    fn poll_confirm(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self {
            Self::Ready(_) => Poll::Ready(Ok(())),
            Self::Failed => Poll::Ready(Err(io::ErrorKind::ConnectionAborted.into())),
            Self::Opening {
                confirmation,
                blocked,
            } => {
                match std::task::ready!(confirmation.as_mut().poll(cx)) {
                    Ok(recv) => {
                        *self = Self::Ready(recv);
                        Poll::Ready(Ok(()))
                    }
                    Err(error) => {
                        // A local confirmation deadline does not generate a
                        // QUIC write event. Notify the other half explicitly.
                        let writer = blocked.take();
                        *self = Self::Failed;
                        if let Some(writer) = writer {
                            writer.wake();
                        }
                        Poll::Ready(Err(error))
                    }
                }
            }
        }
    }

    fn confirmed(&mut self) -> &mut RecvStream {
        let Self::Ready(recv) = self else {
            unreachable!("only a confirmed stream exposes the receive half")
        };
        recv
    }
}

impl AsyncRead for Stream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        if let Err(error) = std::task::ready!(self.recv.poll_confirm(cx)) {
            self.failed_confirmation();
            return Poll::Ready(Err(error));
        }
        AsyncRead::poll_read(Pin::new(self.recv.confirmed()), cx, buf)
    }
}

impl AsyncWrite for Stream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if matches!(self.recv, Receive::Failed) {
            return Poll::Ready(Err(io::ErrorKind::ConnectionAborted.into()));
        }
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let this = &mut *self;
        let poll = match &mut this.credit {
            Some(writer) => writer.poll_slice(cx, &mut this.send, buf),
            None => AsyncWrite::poll_write(Pin::new(&mut this.send), cx, buf),
        };
        self.track_write(cx, poll.is_pending());
        let n = std::task::ready!(poll)?;
        #[cfg(windows)]
        self.uploaded(n);
        Poll::Ready(Ok(n))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        AsyncWrite::poll_flush(Pin::new(&mut self.send), cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        this.recv.clear_writer();
        Self::prepare_fin(&mut this.credit, this._client.as_deref());
        AsyncWrite::poll_shutdown(Pin::new(&mut this.send), cx)
    }
}
