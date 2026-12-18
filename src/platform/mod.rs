//! Automatic TUN routing is owned by the listener. Every core-originated dial gets a
//! bypass socket before connect; otherwise the first packet can enter the TUN again.
#[cfg(feature = "tun")]
use crate::config::Inbound;
use crate::wire::invalid;
#[cfg(feature = "tun")]
use ipnet::IpNet;
use socket2::{Domain, Protocol, Socket, Type};
use std::{
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
};
use tokio::net::{TcpSocket, TcpStream};
use tokio::time::{Instant, timeout_at};

#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "linux")]
use linux as os;
#[cfg(target_os = "linux")]
pub(crate) use linux::splice;
#[cfg(windows)]
mod windows;
#[cfg(windows)]
use windows as os;

#[derive(Clone, Copy, Default)]
pub(crate) struct Egress {
    tun: Option<u32>,
    #[cfg(target_os = "linux")]
    dns_link: u32,
}
/// OS routing inputs relevant to reusing an authenticated QUIC connection.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Default)]
pub(crate) struct NetworkPath {
    interface: u32,
    gateway: Option<IpAddr>,
    source: Option<IpAddr>,
}
/// Keep the OS link attached to the nameserver all the way through UDP and TCP.
#[derive(Clone, Copy)]
pub(crate) struct NameServer {
    pub address: SocketAddr,
    pub egress: Egress,
}

/// Keep resolver order and the overall deadline, leaving a share of the
/// remaining time for each untried address. A fast error costs no extra wait.
pub(crate) async fn try_addresses<A, T, F: Future<Output = io::Result<T>>>(
    addresses: impl IntoIterator<Item = A, IntoIter: ExactSizeIterator>,
    deadline: Instant,
    mut attempt: impl FnMut(A, Instant) -> F,
) -> io::Result<T> {
    let mut last = None;
    let mut addresses = addresses.into_iter();
    while let Some(address) = addresses.next() {
        let remaining = addresses.len() + 1;
        let now = Instant::now();
        if now >= deadline {
            return Err(io::ErrorKind::TimedOut.into());
        }
        let until = if remaining == 1 {
            deadline
        } else {
            now + (deadline - now) / u32::try_from(remaining).unwrap_or(u32::MAX)
        };
        match timeout_at(until, attempt(address, until)).await {
            Ok(Ok(value)) => return Ok(value),
            Ok(Err(error)) => last = Some(error),
            Err(_) => last = Some(io::ErrorKind::TimedOut.into()),
        }
    }
    Err(last.unwrap_or_else(|| invalid("no reachable address")))
}

#[tokio::test(start_paused = true)]
async fn address_attempts_share_the_deadline_and_stop_at_success() {
    use std::time::Duration;
    let start = Instant::now();
    let end = start + Duration::from_secs(6);
    let mut tried = Vec::new();
    let result = try_addresses([1, 2, 3, 4], end, |id, _| {
        tried.push(id);
        async move {
            match id {
                1 => Err(io::ErrorKind::ConnectionRefused.into()),
                2 => std::future::pending().await,
                _ => Ok(id),
            }
        }
    })
    .await;
    assert_eq!(result.unwrap(), 3);
    assert_eq!(tried, [1, 2, 3]);
    assert_eq!(start.elapsed(), Duration::from_secs(2));
    let error = try_addresses([1, 2], end, |_, _| std::future::pending::<io::Result<()>>())
        .await
        .unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::TimedOut);
    assert_eq!(Instant::now(), end);
}

impl Egress {
    pub fn tun(index: u32) -> Self {
        Self {
            tun: Some(index),
            #[cfg(target_os = "linux")]
            dns_link: 0,
        }
    }
    pub fn managed(self) -> bool {
        self.tun.is_some_and(|i| i != 0)
    }
    pub fn detected() -> Self {
        Self::tun(0)
    }
    pub fn tcp_socket(self, peer: SocketAddr) -> io::Result<TcpSocket> {
        let socket = self.create(peer, Type::STREAM, Protocol::TCP)?;
        Ok(TcpSocket::from_std_stream(socket.into()))
    }
    fn create(self, peer: SocketAddr, kind: Type, proto: Protocol) -> io::Result<Socket> {
        let socket = Socket::new(Domain::for_address(peer), kind, Some(proto))?;
        socket.set_nonblocking(true)?;
        #[cfg(target_os = "linux")]
        if self.dns_link != 0 {
            os::protect_dns_link(&socket, self.tun.unwrap_or(0), self.dns_link)?;
            return Ok(socket);
        }
        if let Some(index) = self.tun {
            os::protect(&socket, peer, index)?;
        }
        Ok(socket)
    }
    pub async fn udp_paths(
        self,
        peers: Vec<SocketAddr>,
    ) -> io::Result<Vec<(SocketAddr, NetworkPath)>> {
        // The kernel usually answers a single RTM_GETROUTE immediately.
        // Keep checking the actual path on every acquisition. Fall back to the
        // bounded blocking lookup if the response is not ready yet.
        #[cfg(target_os = "linux")]
        if let [peer] = peers.as_slice() {
            match os::lookup_path(*peer, self.tun, true) {
                Ok(path) => return Ok(vec![(*peer, path)]),
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
                Err(e) => return Err(e),
            }
        }
        tokio::task::spawn_blocking(move || {
            let mut paths = Vec::new();
            let mut last = invalid("no reachable QUIC endpoint");
            for peer in peers {
                match os::udp_path(peer, self.tun) {
                    Ok(path) => paths.push((peer, path)),
                    Err(e) => last = e,
                }
            }
            if paths.is_empty() {
                Err(last)
            } else {
                Ok(paths)
            }
        })
        .await
        .map_err(io::Error::other)?
    }
    pub fn udp(self, peer: SocketAddr) -> io::Result<std::net::UdpSocket> {
        let socket = self.create(peer, Type::DGRAM, Protocol::UDP)?;
        Self::bind_udp(socket, peer)
    }

    pub fn udp_on_path(
        self,
        peer: SocketAddr,
        path: NetworkPath,
    ) -> io::Result<std::net::UdpSocket> {
        let socket = Socket::new(Domain::for_address(peer), Type::DGRAM, Some(Protocol::UDP))?;
        socket.set_nonblocking(true)?;
        // Only tune the engine's own QUIC socket. Several full GSO trains
        // can arrive while a busy client is forwarding the previous batch.
        #[cfg(target_os = "linux")]
        {
            const BUFFER: usize = 256 * 1024;
            if socket.recv_buffer_size().is_ok_and(|size| size < BUFFER) {
                let _ = socket.set_recv_buffer_size(BUFFER);
            }
        }
        if let Some(index) = self.tun {
            os::protect_path(&socket, peer, index, path)?;
        }
        Self::bind_udp(socket, peer)
    }

    fn bind_udp(socket: Socket, peer: SocketAddr) -> io::Result<std::net::UdpSocket> {
        let local = if peer.is_ipv4() {
            IpAddr::from(Ipv4Addr::UNSPECIFIED)
        } else {
            IpAddr::from(Ipv6Addr::UNSPECIFIED)
        };
        socket.bind(&SocketAddr::new(local, 0).into())?;
        Ok(socket.into())
    }
    pub async fn tcp(
        self,
        peers: impl IntoIterator<Item = SocketAddr, IntoIter: ExactSizeIterator>,
        opts: crate::config::TcpOptions,
    ) -> io::Result<TcpStream> {
        let deadline = Instant::now() + opts.connect;
        let keep = &socket2::TcpKeepalive::new()
            .with_time(opts.idle)
            .with_interval(opts.interval);
        try_addresses(peers, deadline, |peer, _| async move {
            let socket = self.tcp_socket(peer)?;
            socket2::SockRef::from(&socket).set_tcp_keepalive(keep)?;
            socket.connect(peer).await
        })
        .await
    }
    pub async fn dns_datagram(
        self,
        destination: SocketAddr,
        request: &[u8],
    ) -> io::Result<Vec<u8>> {
        let socket = tokio::net::UdpSocket::from_std(self.udp(destination)?)?;
        socket.connect(destination).await?;
        socket.send(request).await?;
        let mut reply = Vec::with_capacity(u16::MAX as usize);
        socket.recv_buf(&mut reply).await?;
        Ok(reply)
    }
    pub async fn physical_dns(
        self,
        question: &str,
        raw: bool,
    ) -> io::Result<Option<Vec<NameServer>>> {
        let index = self.tun.unwrap_or(0);
        if index == 0 && !raw {
            return Ok(None);
        }
        let question = question.to_owned();
        tokio::task::spawn_blocking(move || {
            #[cfg(target_os = "linux")]
            {
                Ok(os::physical_dns(index, &question)?
                    .into_iter()
                    .map(|(link, ip)| {
                        let mut address = SocketAddr::new(ip, 53);
                        if let SocketAddr::V6(v6) = &mut address
                            && v6.ip().is_unicast_link_local()
                        {
                            v6.set_scope_id(link);
                        }
                        NameServer {
                            address,
                            egress: Self {
                                dns_link: link,
                                ..self
                            },
                        }
                    })
                    .collect())
            }
            #[cfg(not(target_os = "linux"))]
            {
                let _ = question;
                Ok(os::physical_dns(index)?
                    .into_iter()
                    .map(|ip| NameServer {
                        address: SocketAddr::new(ip, 53),
                        egress: self,
                    })
                    .collect())
            }
        })
        .await
        .map_err(io::Error::other)?
        .map(Some)
    }
}
#[cfg(feature = "tun")]
pub(crate) type Routes = os::Routes;
#[cfg(all(target_os = "linux", feature = "tun"))]
pub(crate) use linux::redirect::Redirect;
#[cfg(all(windows, feature = "tun"))]
pub(crate) use windows::{flush_dns_cache, rename_interface};

#[cfg(feature = "tun")]
pub(super) fn captured_prefixes(inbound: &Inbound) -> io::Result<Vec<IpNet>> {
    let v4 = inbound.address.iter().any(|a| a.addr().is_ipv4());
    let v6 = inbound.address.iter().any(|a| a.addr().is_ipv6());
    let mut includes = inbound.route_address.clone();
    if includes.is_empty() {
        if v4 {
            includes.push(IpNet::new(Ipv4Addr::UNSPECIFIED.into(), 0).unwrap());
        }
        if v6 {
            includes.push(IpNet::new(Ipv6Addr::UNSPECIFIED.into(), 0).unwrap());
        }
    }
    let mut work = IpNet::aggregate(&includes);
    let excludes = IpNet::aggregate(&inbound.route_exclude_address);
    let mut result = Vec::new();
    while let Some(net) = work.pop() {
        if excludes.iter().any(|e| e.contains(&net)) {
            continue;
        }
        if excludes.iter().any(|e| net.contains(e)) {
            let children = net
                .subnets(net.prefix_len() + 1)
                .map_err(|_| invalid("invalid route prefix"))?;
            work.extend(children);
        } else {
            result.push(net);
        }
        if result.len() + work.len() > 32768 {
            return Err(invalid("too many generated TUN routes"));
        }
    }
    result.sort_unstable();
    Ok(result)
}

#[cfg(not(any(windows, target_os = "linux")))]
mod os {
    use super::*;
    #[cfg(feature = "tun")]
    pub(crate) struct Routes;
    #[cfg(feature = "tun")]
    impl Routes {
        pub fn update(
            &mut self,
            _: &Inbound,
            _: &Inbound,
            _: &tun_rs::AsyncDevice,
        ) -> io::Result<()> {
            Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "automatic TUN routing not supported on this OS",
            ))
        }

        pub fn install(_: &Inbound, _: &tun_rs::AsyncDevice) -> io::Result<Self> {
            Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "automatic TUN routing not supported on this OS",
            ))
        }
    }
    pub(super) fn protect(_: &Socket, _: SocketAddr, _: u32) -> io::Result<()> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "socket protection not supported",
        ))
    }
    pub(super) fn protect_path(
        s: &Socket,
        p: SocketAddr,
        index: u32,
        _path: NetworkPath,
    ) -> io::Result<()> {
        protect(s, p, index)
    }
    pub(super) fn udp_path(_peer: SocketAddr, _tun: Option<u32>) -> io::Result<NetworkPath> {
        Ok(NetworkPath::default())
    }
    pub(super) fn physical_dns(_: u32) -> io::Result<Vec<IpAddr>> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "system DNS not supported",
        ))
    }
}
