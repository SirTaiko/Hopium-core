//! VLESS v0 request/response framing on an established byte stream.
//! This layer provides no encryption. TLS and XTLS Vision require separate transports.
pub mod reality;
#[cfg(feature = "vless-inbound")]
pub(crate) mod server;
mod vision;
pub(crate) mod xudp;

use std::{
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    pin::Pin,
    task::{Context, Poll, ready},
};

use subtle::ConstantTimeEq;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Command {
    Tcp = 1,
    Udp = 2,
}

pub struct Request {
    pub command: Command,
    pub host: String,
    pub port: u16,
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

/// Accept canonical hyphenated UUIDs without including the credential in diagnostics.
pub fn parse_uuid(value: &str) -> io::Result<[u8; 16]> {
    let bytes = value.as_bytes();
    if bytes.len() != 36 {
        return Err(invalid("expected a canonical VLESS UUID"));
    }
    let mut result = [0; 16];
    let mut index = 0;
    for (n, out) in result.iter_mut().enumerate() {
        if matches!(n, 4 | 6 | 8 | 10) {
            if bytes[index] != b'-' {
                return Err(invalid("expected a canonical VLESS UUID"));
            }
            index += 1;
        }
        let digit = |b: u8| {
            (b as char)
                .to_digit(16)
                .ok_or_else(|| invalid("invalid VLESS UUID"))
        };
        *out = ((digit(bytes[index])? << 4) | digit(bytes[index + 1])?) as u8;
        index += 2;
    }
    Ok(result)
}

fn check_domain(name: &str) -> io::Result<()> {
    if name.is_empty()
        || name.len() > u8::MAX as usize
        || !name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_'))
    {
        return Err(invalid("invalid VLESS destination domain"));
    }
    Ok(())
}

fn put_target(header: &mut Vec<u8>, host: &str, port: u16) -> io::Result<()> {
    header.extend_from_slice(&port.to_be_bytes());
    match host.parse::<IpAddr>() {
        Ok(IpAddr::V4(ip)) => {
            header.push(1);
            header.extend_from_slice(&ip.octets());
        }
        Ok(IpAddr::V6(ip)) => {
            header.push(3);
            header.extend_from_slice(&ip.octets());
        }
        Err(_) => {
            check_domain(host)?;
            header.extend_from_slice(&[2, host.len() as u8]);
            header.extend_from_slice(host.as_bytes());
        }
    }
    Ok(())
}

// VLESS v0 addons use a protobuf length-delimited string, field 1.
const VISION_ADDONS: &[u8; 18] = b"\x0a\x10xtls-rprx-vision";
const MUX: u8 = 3;

fn vision_request(user: &[u8; 16], command: Command, host: &str, port: u16) -> io::Result<Vec<u8>> {
    let mut request = Vec::with_capacity(64);
    request.push(0);
    request.extend_from_slice(user);
    request.push(VISION_ADDONS.len() as u8);
    request.extend_from_slice(VISION_ADDONS);
    match command {
        Command::Tcp => {
            request.push(Command::Tcp as u8);
            put_target(&mut request, host, port)?;
        }
        Command::Udp => {
            // The first XUDP frame carries the destination.
            if host.parse::<IpAddr>().is_err() {
                check_domain(host)?;
            }
            request.push(MUX);
        }
    }
    Ok(request)
}

pub async fn client<S: AsyncRead + AsyncWrite + Unpin>(
    mut stream: S,
    uuid: &[u8; 16],
    command: Command,
    host: &str,
    port: u16,
) -> io::Result<ClientStream<S>> {
    let mut header = Vec::with_capacity(278);
    header.push(0);
    header.extend_from_slice(uuid);
    header.extend_from_slice(&[0, command as u8]);
    put_target(&mut header, host, port)?;
    stream.write_all(&header).await?;
    stream.flush().await?;
    Ok(ClientStream {
        stream,
        response: Response::Version,
    })
}

/// The peer may wait for application bytes before sending its response header.
/// Writes pass through immediately. Reads first consume exactly the two header bytes.
pub struct ClientStream<S> {
    stream: S,
    response: Response,
}

/// No read ahead across the VLESS / Vision boundary. Keep partial state
/// across Pending, including when a caller cancels an in-progress read.
enum Response {
    Version,
    Length,
    Addons(u8),
    Done,
}
impl Response {
    fn poll<S: AsyncRead + Unpin + ?Sized>(
        &mut self,
        stream: &mut S,
        cx: &mut Context<'_>,
        allow_addons: bool,
    ) -> Poll<io::Result<()>> {
        while !matches!(self, Self::Done) {
            let len = match self {
                Self::Version => 2,
                Self::Length => 1,
                Self::Addons(n) => usize::from(*n).min(32),
                Self::Done => unreachable!(),
            };
            let mut data = [0; 32];
            let mut buf = ReadBuf::new(&mut data[..len]);
            ready!(Pin::new(&mut *stream).poll_read(cx, &mut buf))?;
            let input = buf.filled();
            if input.is_empty() {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "incomplete VLESS response",
                )));
            }
            let remaining = match self {
                Self::Version if input[0] != 0 => {
                    return Poll::Ready(Err(invalid("unsupported VLESS response version")));
                }
                Self::Version if input.len() == 1 => {
                    *self = Self::Length;
                    continue;
                }
                Self::Version => input[1],
                Self::Length => input[0],
                Self::Addons(n) => *n - input.len() as u8,
                Self::Done => unreachable!(),
            };
            *self = match remaining {
                0 => Self::Done,
                _ if allow_addons => Self::Addons(remaining),
                _ => return Poll::Ready(Err(invalid("unsupported VLESS response addons"))),
            };
        }
        Poll::Ready(Ok(()))
    }
}
#[cfg(target_os = "linux")]
impl ClientStream<tokio::net::TcpStream> {
    /// Plain VLESS has no framing after the response. The peer may wait
    /// for the first application bytes, so writes must remain independent
    /// of the header read. Never read ahead into the payload.
    pub(crate) fn split_plain(
        &mut self,
    ) -> (
        tokio::net::tcp::WriteHalf<'_>,
        impl Future<Output = io::Result<tokio::net::tcp::ReadHalf<'_>>> + '_,
    ) {
        let (mut reader, writer) = self.stream.split();
        let response = &mut self.response;
        (writer, async move {
            std::future::poll_fn(|cx| response.poll(&mut reader, cx, false)).await?;
            Ok(reader)
        })
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for ClientStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if output.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        let this = self.as_mut().get_mut();
        ready!(this.response.poll(&mut this.stream, cx, false))?;
        Pin::new(&mut self.stream).poll_read(cx, output)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for ClientStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.stream).poll_write(cx, bytes)
    }
    fn is_write_vectored(&self) -> bool {
        self.stream.is_write_vectored()
    }
    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.stream).poll_write_vectored(cx, bufs)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }
}

async fn authenticate<S: AsyncRead + Unpin>(
    stream: &mut S,
    users: &[[u8; 16]],
) -> io::Result<[u8; 16]> {
    if stream.read_u8().await? != 0 {
        return Err(invalid("unsupported VLESS request version"));
    }
    let mut user = [0; 16];
    stream.read_exact(&mut user).await?;
    let allowed = users.iter().fold(0u8, |found, candidate| {
        found | candidate.ct_eq(&user).unwrap_u8()
    });
    if allowed == 0 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "VLESS authentication failed",
        ));
    }
    Ok(user)
}

pub async fn accept<S: AsyncRead + Unpin>(
    stream: &mut S,
    users: &[[u8; 16]],
) -> io::Result<Request> {
    authenticate(stream, users).await?;
    if stream.read_u8().await? != 0 {
        return Err(invalid("unsupported VLESS flow or request addons"));
    }
    let command = match stream.read_u8().await? {
        1 => Command::Tcp,
        2 => Command::Udp,
        _ => return Err(invalid("unsupported VLESS command")),
    };
    let (host, port) = read_target(stream).await?;
    Ok(Request {
        command,
        host,
        port,
    })
}

async fn read_target<S: AsyncRead + Unpin>(stream: &mut S) -> io::Result<(String, u16)> {
    let port = stream.read_u16().await?;
    let host = match stream.read_u8().await? {
        1 => {
            let mut octets = [0; 4];
            stream.read_exact(&mut octets).await?;
            Ipv4Addr::from(octets).to_string()
        }
        2 => {
            let len = stream.read_u8().await? as usize;
            let mut name = vec![0; len];
            stream.read_exact(&mut name).await?;
            let name =
                String::from_utf8(name).map_err(|_| invalid("invalid VLESS domain encoding"))?;
            check_domain(&name)?;
            name
        }
        3 => {
            let mut octets = [0; 16];
            stream.read_exact(&mut octets).await?;
            Ipv6Addr::from(octets).to_string()
        }
        _ => return Err(invalid("unsupported VLESS address type")),
    };
    Ok((host, port))
}
pub async fn respond<S: AsyncWrite + Unpin>(stream: &mut S) -> io::Result<()> {
    stream.write_all(&[0, 0]).await?;
    stream.flush().await
}

pub async fn read_packet<S: AsyncRead + Unpin>(stream: &mut S) -> io::Result<Vec<u8>> {
    let len = stream.read_u16().await? as usize;
    let mut packet = vec![0; len];
    stream.read_exact(&mut packet).await?;
    Ok(packet)
}

pub async fn write_packet<S: AsyncWrite + Unpin>(stream: &mut S, packet: &[u8]) -> io::Result<()> {
    use bytes::Buf;
    let len = u16::try_from(packet.len()).map_err(|_| invalid("VLESS UDP datagram too large"))?;
    let header = len.to_be_bytes();
    stream
        .write_all_buf(&mut Buf::chain(header.as_slice(), packet))
        .await?;
    stream.flush().await
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Writer {
        limit: usize,
        writes: usize,
        wire: Vec<u8>,
    }

    impl AsyncWrite for Writer {
        fn poll_write(
            self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            self.poll_write_vectored(cx, &[io::IoSlice::new(buf)])
        }

        fn is_write_vectored(&self) -> bool {
            true
        }

        fn poll_write_vectored(
            mut self: Pin<&mut Self>,
            _: &mut Context<'_>,
            bufs: &[io::IoSlice<'_>],
        ) -> Poll<io::Result<usize>> {
            self.writes += 1;
            let mut n = 0;
            for buf in bufs {
                let accepted = (self.limit - n).min(buf.len());
                self.wire.extend_from_slice(&buf[..accepted]);
                n += accepted;
            }
            Poll::Ready(Ok(n))
        }

        fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    #[tokio::test]
    async fn udp_length_and_payload_share_a_write_and_survive_short_writes() -> io::Result<()> {
        for limit in [64, 1, 2, 3, 5] {
            let writer = Writer {
                limit,
                writes: 0,
                wire: Vec::new(),
            };
            let mut client = ClientStream {
                stream: writer,
                response: Response::Version,
            };
            write_packet(&mut client, b"abcdef").await?;
            assert_eq!(client.stream.wire, b"\x00\x06abcdef");
            assert_eq!(client.stream.writes, 8_usize.div_ceil(limit));
        }
        Ok(())
    }
}
