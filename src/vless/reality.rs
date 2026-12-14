//! REALITY authentication is confined to this transport. The caller owns the TCP
//! socket, so interface binding, DNS selection and connection deadlines stay with the runtime.
use std::{
    io,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
};

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use tokio::{
    io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf},
    net::TcpStream,
};
use xray_proxy::vless::{
    DEFAULT_VISION_SEED, VisionStream, VisionStreamIo, VlessCommand, VlessRequest,
    VlessResponseStream, encode_request_header,
};
use xray_routing::{Network, Target, TargetAddr};
use xray_transport::{
    BoxedTransportStream, RealityClientConfig, RealityRuntimeEngine, RealityTlsEngine,
    RustlsRealityTlsSessionProvider,
};

use super::Command;
mod framing;
use framing::VisionWrite;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Browser {
    Chrome133,
    Firefox148,
}

impl Browser {
    pub fn from_alias(alias: &str) -> Option<Self> {
        match alias {
            "chrome" => Some(Self::Chrome133),
            "firefox" => Some(Self::Firefox148),
            _ => None,
        }
    }
    pub fn profile(self) -> &'static str {
        match self {
            Self::Chrome133 => "hellochrome_133",
            Self::Firefox148 => "hellofirefox_148",
        }
    }
}

#[derive(Clone)]
pub struct Reality(RealityClientConfig);

impl Reality {
    pub fn new(
        server_name: &str,
        public_key: &str,
        short_id: &str,
        browser: Browser,
    ) -> io::Result<Self> {
        xray_transport::validate_tls_server_name(server_name)
            .map_err(|_| super::invalid("invalid REALITY server_name"))?;
        let key = URL_SAFE_NO_PAD
            .decode(public_key)
            .map_err(|_| super::invalid("invalid REALITY public_key"))?;
        let public_key: [u8; 32] = key
            .try_into()
            .map_err(|_| super::invalid("invalid REALITY public_key length"))?;
        if short_id.len() > 16
            || !short_id.len().is_multiple_of(2)
            || !short_id.bytes().all(|b| b.is_ascii_hexdigit())
        {
            return Err(super::invalid("invalid REALITY short_id"));
        }
        let short_id = (0..short_id.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&short_id[i..i + 2], 16).expect("checked ASCII hex"))
            .collect();
        Ok(Self(RealityClientConfig {
            server_name: server_name.to_owned(),
            fingerprint: browser.profile().to_owned(),
            public_key,
            short_id,
            spider_x: String::new(),
            mldsa65_verify: None,
        }))
    }
}

type ClientVision = VisionStream<VlessResponseStream<Carrier>>;

/// Setting SO_SNDBUF opts this socket out of Winsock's automatic sizing.
/// Only raise the limit on a very short path. The measured interval includes
/// address resolution, routing and the TCP handshake. A slow lookup therefore
/// conservatively keeps the system default.
#[cfg(windows)]
pub(crate) fn tune_send_buffer(
    socket: &socket2::Socket,
    command: Command,
    dial_time: std::time::Duration,
) {
    const LIMIT: usize = 4 * 1024 * 1024;
    if command == Command::Tcp
        && dial_time < std::time::Duration::from_millis(2)
        && socket
            .send_buffer_size()
            .is_ok_and(|current| current < LIMIT)
    {
        // A tuning failure must not discard an established connection.
        let _ = socket.set_send_buffer_size(LIMIT);
    }
}

pub async fn connect(
    tcp: TcpStream,
    cfg: &Reality,
    user: &[u8; 16],
    command: Command,
    host: &str,
    port: u16,
) -> io::Result<impl AsyncRead + AsyncWrite + Unpin + Send + 'static> {
    let dst = target(command, host, port)?;
    let server = tcp.peer_addr()?;
    let peer = Target::new(TargetAddr::Ip(server.ip()), server.port(), Network::Tcp);
    let engine = RealityRuntimeEngine::new(Arc::new(RustlsRealityTlsSessionProvider::new()));
    let handshake = engine
        .prepare_preconnected(&cfg.0, &peer)
        .map_err(|_| super::invalid("invalid REALITY configuration"))?
        .ok_or_else(|| io::Error::other("REALITY transport does not support a supplied socket"))?;
    // Send short handshake and VLESS writes without waiting for delayed ACKs.
    tcp.set_nodelay(true)?;
    let mut tls = handshake
        .complete(tcp)
        .await
        .map_err(|_| io::Error::other("REALITY handshake failed"))?;
    let header = encode_request_header(&VlessRequest {
        user_id: uuid::Uuid::from_bytes(*user),
        command: match command {
            Command::Tcp => VlessCommand::Tcp,
            Command::Udp => VlessCommand::Mux,
        },
        target: dst,
        flow: Some("xtls-rprx-vision".to_owned()),
    })
    .map_err(|_| super::invalid("invalid VLESS request destination"))?;
    tls.write_all(&header).await?;
    tls.flush().await?;
    let stream: ClientVision = VisionStream::new(
        VlessResponseStream::new(Carrier {
            tls,
            tx: VisionWrite::new(command),
        }),
        *user,
        DEFAULT_VISION_SEED,
    );
    Ok(stream)
}

#[cfg(target_os = "linux")]
pub(crate) fn raw_read(stream: &mut dyn crate::engine::IoStream) -> xray_proxy::vless::RawRead<'_> {
    let stream = stream as &mut dyn std::any::Any;
    stream
        .downcast_mut::<ClientVision>()
        .map_or(xray_proxy::vless::RawRead::Never, ClientVision::raw_read)
}

pub(super) fn target(command: Command, host: &str, port: u16) -> io::Result<Target> {
    let addr = match host.parse() {
        Ok(ip) => TargetAddr::Ip(ip),
        Err(_) => {
            super::check_domain(host)?;
            TargetAddr::Domain(host.to_owned())
        }
    };
    Ok(Target::new(
        addr,
        port,
        match command {
            Command::Tcp => Network::Tcp,
            Command::Udp => Network::Udp,
        },
    ))
}

/// First frame for one UDP association. A fresh stream has its own mux session.
pub async fn write_xudp<S: AsyncWrite + Unpin>(
    stream: &mut S,
    host: &str,
    port: u16,
    packet: &[u8],
    first: bool,
) -> io::Result<()> {
    let dst = target(Command::Udp, host, port)?;
    let frame = if first {
        xray_proxy::vless::encode_xudp_new_packet(&dst, packet, [0; 8])
    } else {
        xray_proxy::vless::encode_xudp_keep_packet(Some(&dst), packet)
    }
    .map_err(|_| super::invalid("invalid VLESS XUDP datagram"))?;
    stream.write_all(&frame).await?;
    stream.flush().await
}

/// Decode one reply from the single XUDP session opened by this client.
pub async fn read_xudp_from<S: AsyncRead + Unpin>(
    stream: &mut S,
) -> io::Result<(Option<(String, u16)>, Vec<u8>)> {
    use tokio::io::AsyncReadExt;
    loop {
        let n = stream.read_u16().await? as usize;
        if !(4..=273).contains(&n) {
            return Err(super::invalid("invalid XUDP reply metadata length"));
        }
        let mut frame = vec![0; n];
        stream.read_exact(&mut frame).await?;
        let mut meta = &frame[..];
        if meta.read_u16().await? != 0 {
            return Err(super::invalid("unexpected XUDP reply session"));
        }
        let status = meta.read_u8().await?;
        let flags = meta.read_u8().await?;
        if status == 3 || flags & 2 != 0 {
            return Err(io::ErrorKind::ConnectionAborted.into());
        }
        if flags & !1 != 0 || !matches!(status, 2 | 4) {
            return Err(super::invalid("unsupported XUDP reply"));
        }
        let source = if meta.is_empty() {
            None
        } else {
            if meta.read_u8().await? != 2 {
                return Err(super::invalid("invalid XUDP reply network"));
            }
            let dst = super::read_target(&mut meta).await?;
            if !meta.is_empty() {
                return Err(super::invalid("unexpected XUDP reply fields"));
            }
            Some(dst)
        };
        if flags == 1 {
            let payload = super::read_packet(stream).await?;
            if status == 2 {
                return Ok((source, payload));
            }
        }
    }
}

pub async fn read_xudp<S: AsyncRead + Unpin>(stream: &mut S) -> io::Result<Vec<u8>> {
    Ok(read_xudp_from(stream).await?.1)
}

struct Carrier {
    tls: BoxedTransportStream,
    tx: VisionWrite,
}

impl AsyncRead for Carrier {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut *self.tls).poll_read(cx, buf)
    }
}
impl AsyncWrite for Carrier {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        this.tx.poll_write(Pin::new(&mut *this.tls), cx, bytes)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut *self.tls).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut *self.tls).poll_shutdown(cx)
    }
}
impl VisionStreamIo for Carrier {
    #[cfg(target_os = "linux")]
    fn raw_read_direct(&mut self) -> xray_proxy::vless::RawRead<'_> {
        self.tls.raw_read_direct()
    }

    fn release_record_alignment(&mut self) {
        // Vision calls this hook only after decoding the peer's End command.
        self.tx.peer_end();
        self.tls.release_record_alignment()
    }
    fn poll_read_direct(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut *self.tls).poll_read_direct(cx, buf)
    }
    fn poll_write_direct(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        if self.tx.keep_tls() {
            Pin::new(&mut *self.tls).poll_write(cx, bytes)
        } else {
            Pin::new(&mut *self.tls).poll_write_direct(cx, bytes)
        }
    }
    fn poll_flush_direct(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.tx.keep_tls() {
            Pin::new(&mut *self.tls).poll_flush(cx)
        } else {
            Pin::new(&mut *self.tls).poll_flush_direct(cx)
        }
    }
    fn poll_shutdown_direct(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<io::Result<()>> {
        if self.tx.keep_tls() {
            Pin::new(&mut *self.tls).poll_shutdown(cx)
        } else {
            Pin::new(&mut *self.tls).poll_shutdown_direct(cx)
        }
    }
}

#[cfg(all(test, windows))]
mod socket_tests {
    use super::*;
    use socket2::{Domain, Protocol, Socket, Type};
    use std::time::Duration;

    #[test]
    fn only_a_short_tcp_dial_raises_the_buffer() {
        let socket = Socket::new(Domain::IPV4, Type::STREAM, Some(Protocol::TCP)).unwrap();
        socket.set_send_buffer_size(64 * 1024).unwrap();
        let initial = socket.send_buffer_size().unwrap();
        for (command, ms) in [(Command::Udp, 0), (Command::Tcp, 2), (Command::Tcp, 170)] {
            tune_send_buffer(&socket, command, Duration::from_millis(ms));
            assert_eq!(socket.send_buffer_size().unwrap(), initial);
        }
        tune_send_buffer(&socket, Command::Tcp, Duration::from_millis(1));
        assert_eq!(socket.send_buffer_size().unwrap(), 4 * 1024 * 1024);
        socket.set_send_buffer_size(8 * 1024 * 1024).unwrap();
        tune_send_buffer(&socket, Command::Tcp, Duration::ZERO);
        assert_eq!(socket.send_buffer_size().unwrap(), 8 * 1024 * 1024);
    }
}
