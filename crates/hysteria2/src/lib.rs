//! Native HTTP/3 authentication and TCP/UDP proxying over Hysteria 2.
//! Uses the host's Tokio runtime. Callers own routing and destination sockets.
mod bbr;
mod client;
mod congestion;
#[cfg(target_os = "linux")]
mod relay;
#[cfg(any(feature = "server", target_os = "linux"))]
mod send_window;
#[cfg(feature = "server")]
mod server;
mod udp;
#[cfg(any(windows, test))]
mod windows_timer;
mod wire;
#[cfg(windows)]
pub use windows_timer::with_windows_upload_timer;

pub use bbr::Profile as BbrProfile;
pub use client::{Client, ClientConfig};
pub use congestion::CongestionControl;
#[cfg(feature = "server")]
pub use server::{Request, Server, ServerConfig, TcpRequest};
pub use udp::UdpSession;

use quinn::{RecvStream, SendStream};
use std::{
    future::Future,
    io,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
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

async fn deadline<T>(f: impl Future<Output = io::Result<T>>) -> io::Result<T> {
    tokio::time::timeout(DEADLINE, f)
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "Hysteria2 handshake deadline"))?
}

// ring is the selected provider for ordinary QUIC TLS; this profile does not offer hybrid KEMs.
#[allow(deprecated, reason = "explicit non-PQ provider for this QUIC backend")]
fn crypto_provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

fn transport(rate: Arc<congestion::Rate>) -> quinn::TransportConfig {
    let mut transport = quinn::TransportConfig::default();
    // At 300 Mbit/s and 170 ms RTT a single stream needs about 6.1 MiB
    // of in-flight data. Quinn allocates receive buffers as data arrives.
    // The connection window bounds the aggregate across multiplexed streams.
    transport
        .max_concurrent_bidi_streams(64u32.into())
        .max_concurrent_uni_streams(8u32.into())
        .receive_window(CONNECTION_RECEIVE_WINDOW.into())
        .stream_receive_window(STREAM_RECEIVE_WINDOW.into())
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
    _client: Option<Arc<client::Lifetime>>,
}

impl Stream {
    #[cfg(windows)]
    fn uploaded(&self, n: usize) {
        if self._client.as_ref().is_some_and(|c| c.long_upload) {
            windows_timer::upload(n);
        }
    }

    /// Enqueue an owned prefix for retransmission. On Pending or error the
    /// chunk is unchanged. On success it contains only the unsent suffix.
    pub fn poll_write_chunk(
        &mut self,
        cx: &mut Context<'_>,
        chunk: &mut bytes::Bytes,
    ) -> Poll<io::Result<usize>> {
        if matches!(self.recv, Receive::Failed) {
            return Poll::Ready(Err(io::ErrorKind::ConnectionAborted.into()));
        }
        let written =
            std::task::ready!(self.send.poll_write_chunks(cx, std::slice::from_mut(chunk)))?;
        #[cfg(windows)]
        self.uploaded(written.bytes);
        Poll::Ready(Ok(written.bytes))
    }
}

// Never expose a TCPResponse or its padding to a caller. The pending
// acknowledgement lives in the stream so cancelling a read does not restart
// parsing, and dropping the stream also drops the pending receive half.
enum Receive {
    Ready(RecvStream),
    Opening(Pin<Box<dyn Future<Output = io::Result<RecvStream>> + Send + Sync>>),
    Failed,
}

impl Receive {
    fn poll_confirm(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self {
            Self::Ready(_) => Poll::Ready(Ok(())),
            Self::Failed => Poll::Ready(Err(io::ErrorKind::ConnectionAborted.into())),
            Self::Opening(confirmation) => {
                match std::task::ready!(confirmation.as_mut().poll(cx)) {
                    Ok(recv) => {
                        *self = Self::Ready(recv);
                        Poll::Ready(Ok(()))
                    }
                    Err(error) => {
                        *self = Self::Failed;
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
        std::task::ready!(self.recv.poll_confirm(cx))?;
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
        let n = std::task::ready!(AsyncWrite::poll_write(Pin::new(&mut self.send), cx, buf))?;
        #[cfg(windows)]
        self.uploaded(n);
        Poll::Ready(Ok(n))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        AsyncWrite::poll_flush(Pin::new(&mut self.send), cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        AsyncWrite::poll_shutdown(Pin::new(&mut self.send), cx)
    }
}
