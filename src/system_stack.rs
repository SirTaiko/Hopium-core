//! Translate captured TCP segments into connections accepted by the host TCP stack.
//! The listener address is on the TUN. Only a synthetic on-link peer with a pending
//! allocation may open a proxy flow. Application routing sees the original tuple.
mod diagnostics;
mod packet;
mod table;

use crate::{engine::Shared, wire::invalid};
use ipnet::IpNet;
#[cfg(target_os = "linux")]
pub(crate) use packet::tcp_seed;
use packet::{DropReason, Frame, Tuple};
pub(crate) use packet::{safe_v4_options, safe_v6_options};
use socket2::{Domain, Protocol, Socket, Type};
use std::{
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};
pub(crate) use table::Lease;
use table::Table;
use tokio::net::{TcpListener, TcpStream};

#[derive(Clone, Copy)]
struct Pair {
    local: IpAddr,
    peer: IpAddr,
    broadcast: Option<IpAddr>,
}

fn pairs(prefixes: &[IpNet]) -> io::Result<Vec<Pair>> {
    let mut families = Vec::new();
    let assigned: std::collections::HashSet<_> =
        prefixes.iter().map(|prefix| prefix.addr()).collect();
    for prefix in prefixes {
        let local = prefix.addr();
        if families
            .iter()
            .any(|pair: &Pair| pair.local.is_ipv4() == local.is_ipv4())
        {
            continue;
        }
        let (x, lo, hi) = match *prefix {
            IpNet::V4(net) => {
                let reserve = u128::from(net.prefix_len() <= 30);
                (
                    u128::from(u32::from(net.addr())),
                    u128::from(u32::from(net.network())) + reserve,
                    u128::from(u32::from(net.broadcast())) - reserve,
                )
            }
            IpNet::V6(net) => (
                u128::from(net.addr()),
                u128::from(net.network()) + u128::from(net.prefix_len() <= 126),
                u128::from(net.broadcast()),
            ),
        };
        if hi <= lo || !(lo..=hi).contains(&x) {
            continue;
        }
        let addr = |n: u128| match local {
            IpAddr::V4(_) => IpAddr::V4(Ipv4Addr::from(n as u32)),
            IpAddr::V6(_) => IpAddr::V6(Ipv6Addr::from(n)),
        };
        // At most one try per already assigned address plus one free candidate.
        let peer = (1..=prefixes.len() + 1)
            .flat_map(|delta| [x.checked_add(delta as u128), x.checked_sub(delta as u128)])
            .flatten()
            .filter(|n| (lo..=hi).contains(n))
            .map(addr)
            .find(|candidate| !candidate.is_unspecified() && !assigned.contains(candidate));
        if let Some(peer) = peer {
            let broadcast = match prefix {
                IpNet::V4(n) if n.prefix_len() <= 30 => Some(IpAddr::V4(n.broadcast())),
                _ => None,
            };
            families.push(Pair {
                local,
                peer,
                broadcast,
            });
        }
    }
    if families.is_empty()
        || prefixes.iter().any(|p| {
            !families
                .iter()
                .any(|pair| p.addr().is_ipv4() == pair.local.is_ipv4())
        })
    {
        return Err(invalid(
            "system TCP requires an unused on-link peer address for each family",
        ));
    }
    Ok(families)
}

/// ICMP injected into the host must originate on the peer side. Using the
/// host's own TUN address as an incoming router source is rejected on Linux.
pub(crate) fn control_peer(prefixes: &[IpNet], v6: bool) -> Option<IpAddr> {
    let family: Vec<_> = prefixes
        .iter()
        .copied()
        .filter(|n| n.addr().is_ipv6() == v6)
        .collect();
    pairs(&family).ok()?.first().map(|p| p.peer)
}

pub(crate) fn validate_addresses(prefixes: &[IpNet]) -> io::Result<()> {
    pairs(prefixes).map(|_| ())
}

struct Family {
    #[cfg(target_os = "windows")]
    _ingress: crate::platform::TcpIngress,
    pair: Pair,
    addr: SocketAddr,
    listener: TcpListener,
    table: Arc<Mutex<Table>>,
}

pub(crate) struct System {
    diagnostics: diagnostics::Diagnostics,
    v4: Option<Family>,
    v6: Option<Family>,
}
pub(crate) enum Action {
    Udp,
    Inject,
    Drop,
}

impl System {
    pub async fn bind(
        prefixes: &[IpNet],
        interface: &str,
        index: u32,
        max_flows: usize,
    ) -> io::Result<Self> {
        let mut system = Self {
            v4: None,
            v6: None,
            diagnostics: Default::default(),
        };
        for pair in pairs(prefixes)? {
            let mut addr = SocketAddr::new(pair.local, 0);
            if let SocketAddr::V6(v6) = &mut addr
                && v6.ip().is_unicast_link_local()
            {
                v6.set_scope_id(index);
            }
            let make = || {
                let socket =
                    Socket::new(Domain::for_address(addr), Type::STREAM, Some(Protocol::TCP))?;
                if pair.local.is_ipv6() {
                    socket.set_only_v6(true)?;
                }
                #[cfg(target_os = "linux")]
                socket.bind_device(Some(interface.as_bytes()))?;
                #[cfg(not(target_os = "linux"))]
                let _ = interface;
                socket.set_nonblocking(true)?;
                socket.bind(&addr.into())?;
                socket.listen(256)?;
                TcpListener::from_std(socket.into())
            };
            // A newly configured IPv6 or Wintun address can be tentative during DAD.
            let start = Instant::now();
            let listener = loop {
                match make() {
                    Ok(listener) => break listener,
                    Err(e)
                        if e.kind() == io::ErrorKind::AddrNotAvailable
                            && start.elapsed() < Duration::from_secs(5) =>
                    {
                        tokio::time::sleep(Duration::from_millis(50)).await
                    }
                    Err(e) => return Err(e),
                }
            };
            let addr = listener.local_addr()?;
            let family = Family {
                #[cfg(target_os = "windows")]
                _ingress: crate::platform::TcpIngress::allow(interface, addr, pair.peer)?,
                pair,
                addr,
                listener,
                table: Arc::new(Mutex::new(Table::new(max_flows))),
            };
            if pair.local.is_ipv4() {
                system.v4 = Some(family);
            } else {
                system.v6 = Some(family);
            }
        }
        Ok(system)
    }

    pub fn local_peer(&self, address: IpAddr) -> bool {
        self.v4
            .iter()
            .chain(&self.v6)
            .any(|f| f.pair.peer == address || f.pair.local == address)
    }

    /// The kernel will validate the quoted TCP sequence. Never create a NAT
    /// entry from an ICMP error or forward it to a retired synthetic port.
    pub fn translated_quote(
        &self,
        src: SocketAddr,
        dst: SocketAddr,
    ) -> Option<(SocketAddr, SocketAddr)> {
        let f = if src.is_ipv4() {
            self.v4.as_ref()?
        } else {
            self.v6.as_ref()?
        };
        let table = f.table.lock().unwrap();
        if src.ip() == f.pair.peer && dst == f.addr {
            let reverse = table.reverse(src.port())?;
            let tuple = Tuple {
                source: reverse.destination,
                destination: reverse.source,
            };
            table.active_port(tuple)?;
            return Some((tuple.source, tuple.destination));
        }
        let port = table.active_port(Tuple {
            source: dst,
            destination: src,
        })?;
        Some((f.addr, SocketAddr::new(f.pair.peer, port)))
    }
    pub fn receive(&self, len: usize, mtu: usize) {
        self.diagnostics.receive(len, Some(mtu));
    }
    #[cfg(target_os = "linux")]
    pub fn receive_gso(&self, len: usize) {
        self.diagnostics.receive(len, None);
    }
    pub fn sent(&self) {
        self.sent_many(1);
    }
    pub fn sent_many(&self, count: usize) {
        self.diagnostics.sent(count);
    }
    fn discard(&self, reason: DropReason) -> Action {
        self.diagnostics.drop_frame(reason);
        Action::Drop
    }
    pub fn translate(&self, bytes: &mut [u8]) -> Action {
        let frame = Frame::parse(bytes);
        self.translate_frame(bytes, frame)
    }

    #[cfg(target_os = "linux")]
    pub fn translate_gso(&self, bytes: &mut [u8], partial_start: Option<usize>) -> Action {
        let mode = partial_start.map_or(packet::TcpChecksum::Full, packet::TcpChecksum::Partial);
        let frame = Frame::parse_tcp(bytes, mode);
        self.translate_frame(bytes, frame)
    }

    fn translate_frame(&self, bytes: &mut [u8], frame: Frame) -> Action {
        let segment = match frame {
            Frame::Tcp(segment) => segment,
            Frame::Udp => return Action::Udp,
            Frame::Drop(reason) => return self.discard(reason),
        };
        let tuple = segment.tuple;
        let family = if tuple.source.is_ipv4() {
            self.v4.as_ref()
        } else {
            self.v6.as_ref()
        };
        let Some(family) = family else {
            return Action::Drop;
        };
        if [tuple.source.ip(), tuple.destination.ip()]
            .iter()
            .any(|ip| Some(*ip) == family.pair.broadcast)
        {
            return Action::Drop;
        }
        let mut table = family.table.lock().unwrap();
        let reverse = tuple.source.ip() == family.addr.ip()
            && tuple.source.port() == family.addr.port()
            && tuple.destination.ip() == family.pair.peer;
        let tuple = if reverse {
            let Some(original) = table.reverse(tuple.destination.port()) else {
                return self.discard(DropReason::Mapping);
            };
            original
        } else {
            let Some(port) =
                table.forward(tuple, segment.initial, segment.sequence, Instant::now())
            else {
                return self.discard(DropReason::Mapping);
            };
            Tuple {
                source: SocketAddr::new(family.pair.peer, port),
                destination: family.addr,
            }
        };
        drop(table);
        if segment.rewrite(bytes, tuple) {
            self.diagnostics.translated(reverse, &segment);
            Action::Inject
        } else {
            Action::Drop
        }
    }

    pub async fn run(&self, owner: &Arc<Shared>, tag: &str) -> io::Result<()> {
        async fn accept(family: Option<&Family>) -> io::Result<(TcpStream, SocketAddr, &Family)> {
            let Some(family) = family else {
                return std::future::pending().await;
            };
            let (stream, source) = family.listener.accept().await?;
            Ok((stream, source, family))
        }
        let mut sweep = tokio::time::interval(Duration::from_secs(5));
        loop {
            let (stream, source, family) = tokio::select! {
                result=accept(self.v4.as_ref())=>result?,
                result=accept(self.v6.as_ref())=>result?,
                _=sweep.tick()=>{
                    self.diagnostics.report();
                    for family in self.v4.iter().chain(&self.v6){family.table.lock().unwrap().sweep(Instant::now());}
                    continue;
                }
            };
            if source.ip() != family.pair.peer {
                continue;
            }
            if let Some(lease) = Table::accept(&family.table, source.port()) {
                let (source, destination) = lease.addresses();
                crate::tun::spawn_tcp(owner, tag, stream, source, destination, Some(lease));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn chooses_only_an_unassigned_unicast_peer_in_the_same_prefix() {
        let nets = ["192.0.2.2/30", "fd00:ab::1/126", "fd00:ab::2/128"].map(|s| s.parse().unwrap());
        let targets = pairs(&nets).unwrap();
        assert_eq!(targets[0].peer, "192.0.2.1".parse::<IpAddr>().unwrap());
        assert_eq!(targets[1].peer, "fd00:ab::3".parse::<IpAddr>().unwrap());
        assert!(nets[1].contains(&targets[1].peer));
        for net in ["192.0.2.1/32", "2001:db8::1/128"] {
            assert!(validate_addresses(&[net.parse().unwrap()]).is_err());
        }
    }
}
