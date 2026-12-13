use super::lease::Lease;
use crate::{
    config::Inbound,
    engine::Shared,
    process::Peer,
    sniff::TcpSource,
    wire::{Target, invalid},
};
use socket2::{Domain, Protocol, SockRef, Socket, Type};
use std::{
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::Arc,
};
use tokio::net::{TcpListener, TcpStream};

pub(crate) struct Redirect {
    v4: Option<TcpListener>,
    v6: Option<TcpListener>,
}
fn listen(ip: IpAddr) -> io::Result<TcpListener> {
    let addr = SocketAddr::new(ip, 0);
    let s = Socket::new(Domain::for_address(addr), Type::STREAM, Some(Protocol::TCP))?;
    if ip.is_ipv6() {
        s.set_only_v6(true)?;
    }
    s.set_nonblocking(true)?;
    s.bind(&addr.into())?;
    s.listen(128)?;
    TcpListener::from_std(s.into())
}
impl Redirect {
    pub(super) fn open(cfg: &Inbound) -> io::Result<Self> {
        let v4 = cfg
            .address
            .iter()
            .any(|a| a.addr().is_ipv4())
            .then(|| listen(Ipv4Addr::UNSPECIFIED.into()))
            .transpose()?;
        let v6 = cfg
            .address
            .iter()
            .any(|a| a.addr().is_ipv6())
            .then(|| listen(Ipv6Addr::UNSPECIFIED.into()))
            .transpose()?;
        Ok(Self { v4, v6 })
    }
    pub(super) fn enable(
        &self,
        lease: &mut Lease,
        cfg: &Inbound,
        name: &str,
        index: u32,
    ) -> io::Result<()> {
        // The interface name comes from the kernel; only identifiers safe in nft strings are allowed.
        if !name
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'-' | b'_'))
        {
            return Err(invalid("unsupported interface name for auto_redirect"));
        }
        let table = format!("rustbox_tun_{index}");
        let prefix = format!("inet {table}");
        // Preserve the nft NAT expressions and their conntrack references
        // while toggling which newly created flows are redirected.
        let mut script = format!(
            "nft {table}\ncreate table {prefix}\nadd set {prefix} redirect_protocols {{ type inet_proto; elements = {{ tcp }}; }}\n"
        );
        for (hook, chain) in [("output", "local_out"), ("prerouting", "forward_in")] {
            script += &format!(
                "add chain {prefix} {chain} {{ type nat hook {hook} priority dstnat; policy accept; }}\n"
            );
            let rule = format!("add rule {prefix} {chain}");
            script += &format!(
                "{rule} meta mark & {:#x} == {:#x} return\n",
                super::MARK_MASK,
                super::MARK_PREFIX
            );
            script += &format!("{rule} fib daddr type {{ local, broadcast, multicast }} return\n");
            // Kernel-backed system-stack TCP may send its own return leg to a synthetic peer
            // on the TUN subnet. Let the TUN handle that private leg without re-redirecting it.
            if hook == "output" {
                for net in &cfg.address {
                    let family = if net.addr().is_ipv4() { "ip" } else { "ip6" };
                    script += &format!(
                        "{rule} {family} saddr {} {family} daddr {} return\n",
                        net.addr(),
                        net.trunc()
                    );
                }
            }
            let route = if hook == "output" {
                format!("oifname \"{name}\"")
            } else {
                format!("iifname != \"{name}\" fib daddr . mark oifname \"{name}\"")
            };
            for (family, listener) in [("ipv4", self.v4.as_ref()), ("ipv6", self.v6.as_ref())] {
                if let Some(listener) = listener {
                    script += &format!(
                        "{rule} meta nfproto {family} {route} meta l4proto tcp meta l4proto @redirect_protocols counter redirect to :{}\n",
                        listener.local_addr()?.port()
                    );
                }
            }
        }
        script += "END";
        lease.request(&script)
    }
    pub async fn run(&self, owner: &Arc<Shared>, tag: &str) -> io::Result<()> {
        async fn accept(s: Option<&TcpListener>) -> io::Result<(TcpStream, SocketAddr)> {
            match s {
                Some(s) => s.accept().await,
                None => std::future::pending().await,
            }
        }
        loop {
            let (s, src) =
                tokio::select! {x=accept(self.v4.as_ref())=>x?,x=accept(self.v6.as_ref())=>x?};
            let local = s.local_addr()?;
            let original = if local.is_ipv4() {
                SockRef::from(&s).original_dst_v4()
            } else {
                SockRef::from(&s).original_dst_v6()
            };
            let Some(dest) = original
                .ok()
                .and_then(|a| a.as_socket())
                .filter(|a| *a != local)
            else {
                continue;
            };
            let Ok(target) = Target::new(&dest.ip().to_string(), dest.port()) else {
                continue;
            };
            let Some(permit) = owner.try_slot() else {
                continue;
            };
            let ctx = owner.clone();
            let tag = tag.to_owned();
            owner.tasks.spawn(async move {
                let _permit = permit;
                let mut payload = TcpSource::new(async { Ok(s) });
                if let Ok(flow) = ctx
                    .flow_with(
                        &tag,
                        &target,
                        "tcp",
                        None,
                        Some(Peer::tcp(src, dest)),
                        &mut payload,
                    )
                    .await
                    && let Ok(remote) = flow.open_tcp().await
                    && let Ok(incoming) = payload.replay().await
                {
                    let _ = flow.relay(incoming, remote).await;
                }
            });
        }
    }
}
