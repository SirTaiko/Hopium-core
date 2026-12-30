use hyper::http::{Uri, uri::Authority};
use std::{
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

pub(crate) fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}
pub(crate) fn valid_host(host: &str) -> bool {
    host.parse::<IpAddr>().is_ok() || valid_name(host)
}
pub(crate) fn valid_name(host: &str) -> bool {
    !host.is_empty()
        && host.len() <= 253
        && host
            .strip_suffix('.')
            .unwrap_or(host)
            .split('.')
            .all(|label| {
                !label.is_empty()
                    && label.len() <= 63
                    && label
                        .bytes()
                        .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'-' | b'_'))
            })
}

#[derive(Clone, Debug, Eq, PartialEq, Hash)]
pub(crate) struct Target {
    pub host: String,
    pub port: u16,
}
impl Target {
    pub fn new(host: impl AsRef<str> + Into<String>, port: u16) -> io::Result<Self> {
        Self::validate(host.as_ref(), port)?;
        Ok(Self {
            host: host.into(),
            port,
        })
    }
    fn validate(host: &str, port: u16) -> io::Result<()> {
        if port == 0 || !valid_host(host) {
            return Err(invalid("invalid destination"));
        }
        Ok(())
    }

    pub fn from_socket(addr: SocketAddr) -> io::Result<Self> {
        if addr.port() == 0 {
            return Err(invalid("invalid destination"));
        }
        Ok(Self {
            host: addr.ip().to_string(),
            port: addr.port(),
        })
    }

    #[cfg(feature = "hysteria2-inbound")]
    pub fn parse(addr: &str) -> io::Result<Self> {
        let auth: hyper::http::uri::Authority =
            addr.parse().map_err(|_| invalid("invalid authority"))?;
        Self::from_authority(&auth)
    }
    pub fn from_http_uri(uri: &Uri) -> io::Result<Self> {
        let port = match uri.scheme_str() {
            Some("http") => 80,
            Some("https") => 443,
            _ => return Err(invalid("unsupported URL scheme")),
        };
        let auth = uri.authority().ok_or_else(|| invalid("missing URL host"))?;
        Self::with_default_port(auth, Some(port))
    }

    pub fn from_authority(auth: &Authority) -> io::Result<Self> {
        Self::with_default_port(auth, None)
    }

    fn with_default_port(auth: &Authority, default: Option<u16>) -> io::Result<Self> {
        let make = Self::checked_authority(auth, default)?;
        Ok(make())
    }

    /// Check the entire address now. A payload-only reply need never own the host.
    pub(crate) fn checked_authority(
        auth: &Authority,
        default: Option<u16>,
    ) -> io::Result<impl FnOnce() -> Self + '_> {
        if auth.as_str().contains('@') {
            return Err(invalid("userinfo in destination"));
        }
        // Authority::port_u16 returns None for both absent and invalid ports.
        // host() includes the brackets around an IPv6 literal.
        let host = auth.host();
        let suffix = &auth.as_str()[host.len()..];
        let port = if suffix.is_empty() {
            default.ok_or_else(|| invalid("missing destination port"))?
        } else {
            suffix
                .strip_prefix(':')
                .filter(|s| s.as_bytes().first().is_some_and(u8::is_ascii_digit))
                .and_then(|s| s.parse().ok())
                .ok_or_else(|| invalid("invalid destination port"))?
        };
        let host = host.trim_matches(['[', ']']);
        Self::validate(host, port)?;
        Ok(move || Self {
            host: host.to_owned(),
            port,
        })
    }
    pub fn parsed_authority(&self) -> io::Result<hyper::http::uri::Authority> {
        self.authority()
            .try_into()
            .map_err(|_| invalid("invalid authority"))
    }

    pub fn authority(&self) -> String {
        match self.host.parse::<IpAddr>() {
            Ok(ip) => SocketAddr::new(ip, self.port).to_string(),
            Err(_) => format!("{}:{}", self.host, self.port),
        }
    }
}

/// One validated destination per datagram association. Cache only the
/// complete wire address, never a slice of a packet or a channel handle.
/// A closed flow still goes through the normal admission path.
#[derive(Default)]
pub(crate) struct DatagramTarget {
    wire: Vec<u8>,
    target: Option<Target>,
}

impl DatagramTarget {
    // ATYP + name length + 255 name bytes + port.
    const MAX_KEY: usize = 259;

    fn remember(&mut self, key: &[u8], target: Target) {
        self.wire.clear();
        if key.len() <= Self::MAX_KEY {
            self.wire.extend_from_slice(key);
        }
        self.target = Some(target);
    }

    /// The SOCKS address is self-delimiting. Compare the type, length (if
    /// present), host and port before consuming a previously validated prefix.
    pub(crate) async fn socks(&mut self, packet: &mut &[u8]) -> io::Result<&Target> {
        if self.wire.is_empty() || !packet.starts_with(&self.wire) {
            let frame = *packet;
            let (host, port) = read_addr(packet).await?;
            let dst = Target::new(host, port)?;
            self.remember(&frame[..frame.len() - packet.len()], dst);
        } else {
            *packet = &packet[self.wire.len()..];
        }
        Ok(self.target.as_ref().expect("validated SOCKS address"))
    }

    #[cfg(feature = "hysteria2-inbound")]
    pub(crate) fn hysteria(&mut self, address: &Authority) -> io::Result<&Target> {
        let wire = address.as_str().as_bytes();
        if self.wire.is_empty() || self.wire != wire {
            self.remember(wire, Target::from_authority(address)?);
        }
        Ok(self.target.as_ref().expect("validated HY2 address"))
    }
}

pub(crate) async fn read_addr<R: AsyncRead + Unpin>(r: &mut R) -> io::Result<(String, u16)> {
    let host = match r.read_u8().await? {
        1 => {
            let mut ip = [0; 4];
            r.read_exact(&mut ip).await?;
            Ipv4Addr::from(ip).to_string()
        }
        4 => {
            let mut ip = [0; 16];
            r.read_exact(&mut ip).await?;
            Ipv6Addr::from(ip).to_string()
        }
        3 => {
            let n = r.read_u8().await?;
            let mut buf = vec![0; n.into()];
            r.read_exact(&mut buf).await?;
            String::from_utf8(buf).map_err(|_| invalid("invalid SOCKS hostname"))?
        }
        _ => return Err(invalid("unknown SOCKS address type")),
    };
    Ok((host, r.read_u16().await?))
}
pub(crate) fn encode_addr(host: &str, port: u16, buf: &mut Vec<u8>) -> io::Result<()> {
    match host.parse::<IpAddr>() {
        Ok(IpAddr::V4(ip)) => {
            buf.push(1);
            buf.extend(ip.octets());
        }
        Ok(IpAddr::V6(ip)) => {
            buf.push(4);
            buf.extend(ip.octets());
        }
        Err(_) if valid_name(host) => {
            buf.extend([3, host.len() as u8]);
            buf.extend(host.as_bytes())
        }
        _ => return Err(invalid("invalid SOCKS hostname")),
    }
    buf.extend(port.to_be_bytes());
    Ok(())
}
pub(crate) async fn socks_client<S: AsyncWrite + AsyncRead + Unpin>(
    mut stream: S,
    dst: &Target,
    username: &str,
    password: &str,
) -> io::Result<S> {
    let method = if username.is_empty() { 0 } else { 2 };
    stream.write_all(&[5, 1, method]).await?;
    let mut reply = [0; 2];
    stream.read_exact(&mut reply).await?;
    if reply != [5, method] {
        return Err(invalid("SOCKS authentication negotiation failed"));
    }
    if method == 2 {
        let mut auth = vec![1, username.len() as u8];
        auth.extend(username.as_bytes());
        auth.push(password.len() as u8);
        auth.extend(password.as_bytes());
        stream.write_all(&auth).await?;
        stream.read_exact(&mut reply).await?;
        if reply != [1, 0] {
            return Err(invalid("SOCKS authentication failed"));
        }
    }
    let mut request = vec![5, 1, 0];
    encode_addr(&dst.host, dst.port, &mut request)?;
    stream.write_all(&request).await?;
    let mut status = [0; 3];
    stream.read_exact(&mut status).await?;
    if status != [5, 0, 0] {
        return Err(io::Error::other("SOCKS connect failed"));
    }
    read_addr(&mut stream).await?;
    Ok(stream)
}

#[cfg(test)]
mod datagram_target_tests {
    use super::*;

    #[tokio::test]
    async fn cached_socks_headers_include_the_port_and_leave_each_payload_intact() {
        let mut last = DatagramTarget::default();
        for (host, port) in [
            ("192.0.2.1", 53),
            ("192.0.2.1", 5353),
            ("example.org", 53),
            ("example.com", 53),
            ("2001:db8::1", 53),
        ] {
            let mut addr = Vec::new();
            encode_addr(host, port, &mut addr).unwrap();
            let expected = Target::new(host, port).unwrap();
            for payload in [&b"one"[..], &b"different"[..], &[]] {
                let mut packet = addr.clone();
                packet.extend_from_slice(payload);
                let mut data = &packet[..];
                assert_eq!(last.socks(&mut data).await.unwrap(), &expected);
                assert_eq!(data, payload);
            }
            for n in 0..addr.len() {
                assert!(last.socks(&mut &addr[..n]).await.is_err());
            }
            let mut invalid_port = addr.clone();
            invalid_port.truncate(addr.len() - 2);
            invalid_port.extend_from_slice(&[0, 0]);
            assert!(last.socks(&mut &invalid_port[..]).await.is_err());
            assert_eq!(last.socks(&mut &addr[..]).await.unwrap(), &expected);
        }
        assert!(last.socks(&mut &[3, 1, 0xff, 0, 1][..]).await.is_err());
    }

    #[cfg(feature = "hysteria2-inbound")]
    #[test]
    fn cached_authority_matches_exact_bytes_and_never_accepts_an_invalid_change() {
        let mut last = DatagramTarget::default();
        for name in [
            "example.org:53",
            "example.org:53",
            "EXAMPLE.org:53",
            "EXAMPLE.org:54",
            "[2001:db8::1]:53",
        ] {
            let addr = Authority::from_static(name);
            assert_eq!(
                *last.hysteria(&addr).unwrap(),
                Target::from_authority(&addr).unwrap()
            );
            assert_eq!(last.wire, name.as_bytes());
        }
        for bad in ["u@host:53", "host", "host:0", "host:65536"] {
            if let Ok(addr) = bad.parse::<Authority>() {
                assert!(last.hysteria(&addr).is_err());
            }
        }
        let addr = Authority::from_static("[2001:db8::1]:53");
        assert_eq!(last.hysteria(&addr).unwrap().port, 53);
    }
}
