//! VLESS v0 request/response framing on an established byte stream.
//! This layer provides no encryption. TLS and XTLS Vision require separate transports.
pub mod reality;
#[cfg(feature = "vless-inbound")]
pub(crate) mod server;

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
    stream.write_all(&header).await?;
    stream.flush().await?;
    Ok(ClientStream {
        stream,
        received: 0,
    })
}

/// The peer may wait for application bytes before sending its response header.
/// Writes pass through immediately. Reads first consume exactly the two header bytes.
pub struct ClientStream<S> {
    stream: S,
    received: usize,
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
        while self.received < 2 {
            let mut prefix = [0; 2];
            let mut buf = ReadBuf::new(&mut prefix[..2 - self.received]);
            ready!(Pin::new(&mut self.stream).poll_read(cx, &mut buf))?;
            if buf.filled().is_empty() {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "missing VLESS response header",
                )));
            }
            if buf.filled().iter().any(|b| *b != 0) {
                return Poll::Ready(Err(invalid("unsupported VLESS response header")));
            }
            self.received += buf.filled().len();
        }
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
    let len = u16::try_from(packet.len()).map_err(|_| invalid("VLESS UDP datagram too large"))?;
    stream.write_all(&len.to_be_bytes()).await?;
    stream.write_all(packet).await?;
    stream.flush().await
}
