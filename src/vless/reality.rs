//! REALITY authentication is confined to this transport. The caller owns the TCP
//! socket, so interface binding, DNS selection and connection deadlines stay with the runtime.
use super::vision::Vision;
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use std::{io, sync::Arc};
use tokio::{
    io::{AsyncRead, AsyncWrite, AsyncWriteExt},
    net::TcpStream,
};
use xray_routing::{Network, Target, TargetAddr};
use xray_transport::{
    RealityClientConfig, RealityRuntimeEngine, RealityTlsEngine, RustlsRealityTlsSessionProvider,
};

use super::Command;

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
    let header = super::vision_request(user, command, host, port)?;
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
    tls.write_all(&header).await?;
    tls.flush().await?;
    Ok(Vision::client(tls, *user, command))
}

#[cfg(target_os = "linux")]
pub(crate) fn raw_read(stream: &mut dyn crate::engine::IoStream) -> xray_transport::RawRead<'_> {
    let stream = stream as &mut dyn std::any::Any;
    stream
        .downcast_mut::<Vision>()
        .map_or(xray_transport::RawRead::Never, Vision::raw_read)
}

/// First frame for one UDP association. A fresh stream has its own mux session.
pub async fn write_xudp<S: AsyncWrite + Unpin>(
    stream: &mut S,
    host: &str,
    port: u16,
    packet: &[u8],
    first: bool,
) -> io::Result<()> {
    super::xudp::Encoder::default()
        .write(stream, 0, host, port, first, packet)
        .await
}

/// Decode one reply from the single XUDP session opened by this client.
pub async fn read_xudp_from<S: AsyncRead + Unpin>(
    stream: &mut S,
) -> io::Result<(Option<(String, u16)>, Vec<u8>)> {
    use tokio::io::AsyncReadExt;
    loop {
        let n = stream.read_u16().await? as usize;
        if !(4..=super::xudp::MAX_META).contains(&n) {
            return Err(super::invalid("invalid XUDP reply metadata length"));
        }
        let mut frame = [0; super::xudp::MAX_META];
        stream.read_exact(&mut frame[..n]).await?;
        let mut meta = &frame[..n];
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
