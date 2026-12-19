pub(crate) mod direct_mtu;
mod fragments;
#[cfg(target_os = "linux")]
mod gro;
mod icmp;
mod ip;
mod tcp;
#[cfg(windows)]
mod wintun;
use bytes::Bytes;
use ipnet::IpNet;
use std::{
    collections::HashMap,
    io,
    net::SocketAddr,
    sync::{
        Arc, Mutex,
        atomic::{AtomicU16, Ordering},
    },
};
use tokio::{sync::mpsc, task::JoinSet};
use tun_rs::AsyncDevice;

#[cfg(test)]
mod tests;

use crate::config::{InboundKind, OutboundKind};
use crate::{
    config::{Inbound, Optimisation},
    datagram::{UDP_BURST_QUEUE, UDP_FLOW_QUEUE, UdpQueueDrops, forward},
    engine::Shared,
    wire::{Target, invalid},
};

/// A neighbour for automatic DNS, ICMP and routes. A /32 or /128 TUN still supports
/// TCP and UDP even if the owner provided no on-link peer address.
pub(crate) fn control_peer(prefixes: &[IpNet], v6: bool) -> Option<std::net::IpAddr> {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
    for prefix in prefixes.iter().filter(|p| p.addr().is_ipv6() == v6) {
        let local = prefix.addr();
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
        // An IPv6 interface may itself use the all-zero host identifier.
        // Keep it out of the candidate set, without discarding the prefix.
        if local.is_ipv4() && !(lo..=hi).contains(&x) {
            continue;
        }
        let candidate = (1..=prefixes.len() + 1)
            .flat_map(|d| [x.checked_add(d as u128), x.checked_sub(d as u128)])
            .flatten()
            .filter(|n| (lo..=hi).contains(n))
            .map(|n| match local {
                IpAddr::V4(_) => IpAddr::V4(Ipv4Addr::from(n as u32)),
                IpAddr::V6(_) => IpAddr::V6(Ipv6Addr::from(n)),
            })
            .find(|a| ip::unicast(*a) && !prefixes.iter().any(|net| net.addr() == *a));
        if candidate.is_some() {
            return candidate;
        }
    }
    None
}

pub(crate) struct Prepared {
    control: Arc<Control>,
    tcp: tcp::Stack,
    addresses: Vec<IpNet>,
}

// The data-plane task owns this handle. The Engine keeps a weak reference so TUN
// state and privileged routing resources are released as soon as the task ends.
pub(crate) struct Control {
    routes: Mutex<Option<crate::platform::Routes>>,
    // Stop registered waits and release the packet session before the owner
    // of the network adapter is dropped.
    #[cfg(windows)]
    session: Option<wintun::Session>,
    device: AsyncDevice,
    mtu: AtomicU16,
    external: bool,
    #[cfg(target_os = "linux")]
    offload: Option<Optimisation>,
    #[cfg(target_os = "linux")]
    redirect: tokio::sync::watch::Sender<Option<Arc<crate::platform::Redirect>>>,
}

#[cfg(windows)]
use wintun::Delivery;
#[cfg(not(windows))]
type Delivery<'a> = Received;

#[cfg(not(windows))]
struct Received {
    len: usize,
    #[cfg(target_os = "linux")]
    gso: Option<gro::TcpGso>,
    #[cfg(target_os = "linux")]
    parsed: Option<ip::Ip>,
}

#[cfg(not(windows))]
impl Received {
    fn plain(len: usize) -> Self {
        Self {
            len,
            #[cfg(target_os = "linux")]
            gso: None,
            #[cfg(target_os = "linux")]
            parsed: None,
        }
    }
}

impl Control {
    #[cfg(any(windows, target_os = "linux"))]
    pub(crate) fn is_external(&self) -> bool {
        self.external
    }

    async fn recv(&self, packet: &mut [u8]) -> io::Result<Delivery<'_>> {
        #[cfg(target_os = "linux")]
        if self.offload.is_some() {
            return gro::recv(&self.device, packet).await;
        }
        #[cfg(windows)]
        if let Some(io) = &self.session {
            return io.recv().await;
        }
        self.device.recv(packet).await.map(Delivery::plain)
    }

    async fn send(&self, packet: &[u8]) -> io::Result<()> {
        #[cfg(target_os = "linux")]
        if self.offload.is_some() {
            return gro::send(&self.device, packet).await;
        }
        #[cfg(windows)]
        if let Some(io) = &self.session {
            return io.send(packet).await;
        }
        self.device.send(packet).await.map(|_| ())
    }

    fn link(&self) -> tcp::Link {
        #[cfg(target_os = "linux")]
        let segments = match self.offload {
            Some(Optimisation::Server) => 48,
            Some(Optimisation::Client) => 24,
            None => 1,
        };
        #[cfg(not(target_os = "linux"))]
        let segments = 1;
        tcp::Link {
            mtu: self.mtu(),
            segments,
        }
    }
    fn try_recv(&self, buf: &mut [u8]) -> io::Result<Delivery<'_>> {
        #[cfg(target_os = "linux")]
        if self.offload.is_some() {
            return gro::try_recv(&self.device, buf);
        }
        #[cfg(windows)]
        if let Some(io) = &self.session {
            return io.try_recv();
        }
        self.device.try_recv(buf).map(Delivery::plain)
    }
    async fn send_tcp(&self, out: &mut tcp::Output<'_>) -> io::Result<()> {
        if out.bytes.is_empty() {
            return Ok(());
        }
        #[cfg(target_os = "linux")]
        if let Some(mss) = out.gso {
            return gro::send_tcp(&self.device, &mut out.bytes, mss).await;
        }
        self.send(&out.bytes).await
    }

    async fn flush_tcp(&self, tcp: &mut tcp::Stack, reply: &mut tcp::Output<'_>) -> io::Result<()> {
        // Bound each turn so a bulk stream cannot monopolize the device.
        for _ in 0..16 {
            let now = std::time::Instant::now();
            let Some(event) = tcp.immediate(now) else {
                break;
            };
            tcp.drive(event, self.link(), now, reply);
            self.send_tcp(reply).await?;
        }
        Ok(())
    }

    pub fn can_update(&self, before: &Inbound, after: &Inbound) -> bool {
        if self.external || before.kind != InboundKind::Tun {
            return false;
        }
        #[cfg(windows)]
        if before.auto_route
            && before.address.iter().any(|net| net.addr().is_ipv4())
            && control_peer(&before.address, false).is_none()
            && !before
                .route_exclude_address
                .iter()
                .filter(|net| net.addr().is_ipv4())
                .eq(after
                    .route_exclude_address
                    .iter()
                    .filter(|net| net.addr().is_ipv4()))
        {
            // An on-link fallback can synthesize broadcast routes that collide
            // with replacement prefixes. Its IPv4 exclusions require a restart.
            return false;
        }
        let mut unchanged = after.clone();
        unchanged.mtu = before.mtu;
        unchanged
            .route_exclude_address
            .clone_from(&before.route_exclude_address);
        #[cfg(target_os = "linux")]
        {
            unchanged.auto_redirect = before.auto_redirect;
        }
        unchanged == *before
    }

    fn mtu(&self) -> usize {
        self.mtu.load(Ordering::Acquire).into()
    }

    pub fn update(&self, before: &Inbound, after: &Inbound) -> io::Result<()> {
        let mut routes = self.routes.lock().unwrap();
        let change_mtu = before.mtu != after.mtu;
        let set_mtu = |mtu| -> io::Result<()> {
            self.device.set_mtu(mtu)?;
            #[cfg(windows)]
            if before.address.iter().any(|net| net.addr().is_ipv6()) {
                self.device.set_mtu_v6(mtu)?;
            }
            Ok(())
        };
        let apply = || -> io::Result<()> {
            if change_mtu {
                set_mtu(after.mtu)?;
                self.mtu.store(after.mtu, Ordering::Release);
            }
            Ok(())
        };
        let result = apply().and_then(|()| {
            if let Some(routes) = routes.as_mut()
                && (before.auto_redirect != after.auto_redirect
                    || before.route_exclude_address != after.route_exclude_address)
            {
                routes.update(before, after, &self.device)?;
                #[cfg(target_os = "linux")]
                self.redirect.send_replace(routes.redirect.clone());
            }
            Ok(())
        });
        if let Err(error) = result {
            if change_mtu {
                set_mtu(before.mtu).map_err(|restore| {
                    io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        format!("TUN update failed ({error}); MTU rollback failed ({restore})"),
                    )
                })?;
                self.mtu.store(before.mtu, Ordering::Release);
            }
            return Err(error);
        }
        Ok(())
    }

    #[cfg(target_os = "linux")]
    async fn run_redirect(&self, owner: &Arc<Shared>, tag: &str) -> io::Result<()> {
        // Once bound, keep the accept sockets for connections tracked by the old
        // redirect policy. A later re-enable uses those same sockets.
        let mut receiver = self.redirect.subscribe();
        let redirect = receiver
            .wait_for(Option::is_some)
            .await
            .map_err(io::Error::other)?
            .clone()
            .expect("redirect published");
        redirect.run(owner, tag).await
    }

    #[cfg(not(target_os = "linux"))]
    async fn run_redirect(&self, _: &Arc<Shared>, _: &str) -> io::Result<()> {
        std::future::pending().await
    }
}

#[cfg(target_os = "linux")]
fn create_device(name: &str, _: Optimisation) -> io::Result<AsyncDevice> {
    use std::{
        fs::OpenOptions,
        os::fd::{AsRawFd, IntoRawFd},
    };
    // TUN_EXCL makes opening an existing persistent or actively owned interface impossible.
    let fd = OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/net/tun")?;
    // ifreq contains only plain C fields; zero also terminates ifr_name.
    let mut req: libc::ifreq = unsafe { std::mem::zeroed() };
    if name.len() >= req.ifr_name.len() {
        return Err(invalid("interface name too long"));
    }
    for (out, &b) in req.ifr_name.iter_mut().zip(name.as_bytes()) {
        *out = b as libc::c_char;
    }
    req.ifr_ifru.ifru_flags = (libc::IFF_TUN | libc::IFF_NO_PI | libc::IFF_TUN_EXCL) as _;
    // The ioctl receives a valid writable ifreq and /dev/net/tun fd.
    if unsafe { libc::ioctl(fd.as_raw_fd(), libc::TUNSETIFF, &mut req) } < 0 {
        return Err(io::Error::last_os_error());
    }
    // TUNSETIFF selected L3, NO_PI and no vnet headers; transfer sole fd ownership.
    unsafe { AsyncDevice::from_fd(fd.into_raw_fd()) }
}
#[cfg(target_os = "windows")]
fn create_device(
    name: &str,
    optimisation: Optimisation,
) -> io::Result<(AsyncDevice, wintun::Session)> {
    // Use the automatically generated Wintun name for opening the session.
    // The operator's interface alias can be different from that name.
    let dll = std::env::current_exe()?.with_file_name("wintun.dll");
    let device = tun_rs::DeviceBuilder::new()
        .enable(false)
        .wintun_file(
            dll.to_str()
                .ok_or_else(|| invalid("invalid Wintun DLL path"))?
                .to_owned(),
        )
        .build_async()?;
    let capacity = match optimisation {
        Optimisation::Client => 1024 * 1024,
        Optimisation::Server => 16 * 1024 * 1024,
    };
    let session = wintun::Session::start(&device, capacity)?;
    if !name.is_empty() {
        crate::platform::rename_interface(&device, name)?;
    }
    Ok((device, session))
}
#[cfg(not(any(target_os = "linux", target_os = "windows")))]
fn create_device(_: &str, _: Optimisation) -> io::Result<AsyncDevice> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "TUN unsupported on this platform",
    ))
}

/// Adopt an already-open Linux L3 TUN file descriptor. The caller transfers
/// ownership. No interface, address, MTU, DNS or routing configuration is changed.
#[cfg(target_os = "linux")]
pub fn adopt_linux_tun(fd: std::os::fd::OwnedFd) -> io::Result<AsyncDevice> {
    use std::os::fd::{AsRawFd, IntoRawFd};
    // TUNGETIFF requires a writable ifreq. An unrelated fd must fail the ioctl.
    let mut req: libc::ifreq = unsafe { std::mem::zeroed() };
    if unsafe { libc::ioctl(fd.as_raw_fd(), libc::TUNGETIFF, &mut req) } < 0 {
        return Err(io::Error::last_os_error());
    }
    let flags = i32::from(unsafe { req.ifr_ifru.ifru_flags }) & 0xffff;
    if flags & (libc::IFF_TUN | libc::IFF_TAP | libc::IFF_NO_PI | libc::IFF_VNET_HDR)
        != libc::IFF_TUN | libc::IFF_NO_PI
    {
        return Err(invalid("expected a layer-3 TUN with no PI or vnet header"));
    }
    // The ioctl above validated the device and framing; from_fd takes sole ownership.
    unsafe { AsyncDevice::from_fd(fd.into_raw_fd()) }
}
impl Prepared {
    pub async fn open(
        cfg: &Inbound,
        optimisation: Optimisation,
        supplied: Option<AsyncDevice>,
    ) -> io::Result<Self> {
        let external = supplied.is_some();
        #[cfg(target_os = "linux")]
        let mut offload = None;
        #[cfg(windows)]
        let pending_session;
        let device = if let Some(device) = supplied {
            #[cfg(windows)]
            {
                pending_session = None;
            }
            if device.mtu()? != cfg.mtu
                || (!cfg.interface_name.is_empty() && device.name()? != cfg.interface_name)
            {
                return Err(invalid(
                    "provided TUN name or MTU differs from configuration",
                ));
            }
            #[cfg(windows)]
            if cfg.address.iter().any(|a| a.addr().is_ipv6()) && device.mtu_v6()? != cfg.mtu {
                return Err(invalid("provided IPv6 MTU differs"));
            }
            let addresses = netconfig_rs::Interface::try_from_index(device.if_index()?)
                .and_then(|i| i.addresses())
                .map_err(|_| io::Error::other("cannot inspect preconfigured TUN addresses"))?;
            if cfg.address.iter().any(|a| !addresses.contains(a)) {
                return Err(invalid("provided TUN lacks a configured address or prefix"));
            }
            device
        } else {
            #[cfg(target_os = "linux")]
            let device = if let Some(device) = gro::open(&cfg.interface_name)? {
                offload = Some(optimisation);
                tracing::debug!("Linux TUN TCP GSO enabled");
                device
            } else {
                tracing::debug!("Linux TUN offload unavailable");
                create_device(&cfg.interface_name, optimisation)?
            };
            #[cfg(not(any(target_os = "linux", windows)))]
            let device = create_device(&cfg.interface_name, optimisation)?;
            #[cfg(windows)]
            let (device, owned_session) = create_device(&cfg.interface_name, optimisation)?;

            device.set_mtu(cfg.mtu)?;
            #[cfg(windows)]
            if cfg.address.iter().any(|net| net.addr().is_ipv6()) {
                device.set_mtu_v6(cfg.mtu)?;
            }
            for prefix in &cfg.address {
                match prefix {
                    IpNet::V4(v) => device.set_network_address(v.addr(), v.prefix_len(), None)?,
                    IpNet::V6(v) => device.add_address_v6(v.addr(), v.prefix_len())?,
                }
            }
            #[cfg(not(windows))]
            device.enabled(true)?;
            #[cfg(windows)]
            {
                pending_session = Some(owned_session);
            }
            device
        };
        // A failing route installation must unwind the packet session
        // before tun-rs closes the device that owns the adapter.
        #[cfg(windows)]
        let session = pending_session;
        let routes = if cfg.auto_route || cfg.dns_mode != crate::options::TunDns::Disabled {
            Some(crate::platform::Routes::install(cfg, &device)?)
        } else {
            None
        };
        #[cfg(target_os = "linux")]
        let redirect =
            tokio::sync::watch::channel(routes.as_ref().and_then(|r| r.redirect.clone())).0;
        Ok(Self {
            control: Arc::new(Control {
                routes: Mutex::new(routes),
                #[cfg(windows)]
                session,
                device,
                mtu: AtomicU16::new(cfg.mtu),
                external,
                #[cfg(target_os = "linux")]
                offload,
                #[cfg(target_os = "linux")]
                redirect,
            }),
            tcp: tcp::Stack::new(optimisation),
            addresses: cfg.address.clone(),
        })
    }
    pub fn control(&self) -> &Arc<Control> {
        &self.control
    }
    pub fn index(&self) -> io::Result<u32> {
        self.control.device.if_index()
    }
    pub fn name(&self) -> io::Result<String> {
        self.control.device.name()
    }
    pub async fn run(self, owner: &Arc<Shared>, tag: &str) -> io::Result<()> {
        let mut tcp = self.tcp;
        use std::{
            hash::{BuildHasher, RandomState},
            sync::{
                Mutex,
                atomic::{AtomicU32, Ordering},
            },
            time::{Duration, Instant},
        };
        let id = AtomicU32::new(RandomState::new().hash_one(tag) as u32);
        let paths = Mutex::new(icmp::UdpPaths::default());
        let (udp_input, udp_rx) = mpsc::channel(UDP_BURST_QUEUE);
        let (udp_output, mut udp_replies) =
            mpsc::channel::<(Bytes, SocketAddr, SocketAddr)>(UDP_BURST_QUEUE);
        let (ptb_output, mut ptb_rx) = mpsc::channel::<(Vec<u8>, usize)>(32);
        let mut controls = icmp::Controls::new(&self.addresses);
        // Config validation permits at most one IPv4 prefix per TUN.
        let broadcast = self.addresses.iter().find_map(|prefix| match prefix {
            IpNet::V4(net) if net.prefix_len() <= 30 => Some(std::net::IpAddr::V4(net.broadcast())),
            _ => None,
        });
        let mut assembler = fragments::Reassembly::default();
        // Read a complete non-jumbo IP packet even when the OS supplies an
        // oversized frame. Never base a PTB on a truncated device read.
        let buffer_size = 65535 + 40;
        #[cfg(windows)]
        let buffer_size = if self.control.session.is_some() {
            0
        } else {
            buffer_size
        };
        let mut buf = vec![0; buffer_size];
        let upload = async {
            let mut reply = tcp::Output::default();
            #[cfg(target_os = "linux")]
            if self.control.offload.is_some() {
                reply.writer = Some(&self.control.device);
            }
            #[cfg(windows)]
            {
                reply.writer = self
                    .control
                    .session
                    .as_ref()
                    .map(|s| s as &dyn tcp::SegmentWriter);
            }
            let mut sweep = tokio::time::interval(Duration::from_secs(1));
            sweep.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            loop {
                // A Windows read that reaches WouldBlock arms a wait on the
                // Wintun event. Keep that wait alive across relay wakeups.
                let first = {
                    let read = self.control.recv(&mut buf);
                    tokio::pin!(read);
                    loop {
                        tokio::task::consume_budget().await;
                        tokio::select! {
                            n=&mut read => break n?,
                            event=tcp.next()=>{
                                tcp.drive(event,self.control.link(),Instant::now(),&mut reply);
                                self.control.send_tcp(&mut reply).await?;
                                self.control.flush_tcp(&mut tcp,&mut reply).await?;
                            }
                            Some((quote,mtu))=ptb_rx.recv()=>{
                                if let Some(response)=controls.error(&quote,Some(mtu),Instant::now()){
                                    self.control.send(&response).await?;
                                }
                            }
                            _=sweep.tick()=>{
                                let now=Instant::now();
                                for quote in assembler.expire(now){
                                    if let Some(response)=controls.error(&quote,None,now){
                                        self.control.send(&response).await?;
                                    }
                                }
                            }
                        }
                    }
                };
                let mut first = Some(first);
                for _ in 0..8 {
                    let received = if let Some(frame) = first.take() {
                        frame
                    } else {
                        match self.control.try_recv(&mut buf) {
                            Ok(frame) => frame,
                            Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                            Err(e) => return Err(e),
                        }
                    };
                    let n = received.len;
                    if n == 0 {
                        continue;
                    }
                    let mtu = self.control.mtu();
                    #[cfg(windows)]
                    let mut packet = received.bytes(&buf);
                    #[cfg(not(windows))]
                    let mut packet = &mut buf[..n];
                    #[cfg(target_os = "linux")]
                    let gso = received.gso.and_then(|gso| gso.fit_mtu(packet, mtu));
                    #[cfg(target_os = "linux")]
                    let (aggregate, partial) = (
                        gso.is_some(),
                        gso.is_some_and(|g| g.partial_start().is_some()),
                    );
                    #[cfg(not(target_os = "linux"))]
                    let (aggregate, partial) = (false, false);
                    let mut assembled = Vec::new();
                    #[cfg(target_os = "linux")]
                    let parsed = received.parsed;
                    #[cfg(not(target_os = "linux"))]
                    let parsed = None;
                    let Some(mut meta) = parsed.or_else(|| ip::Ip::parse(packet, false)) else {
                        continue;
                    };
                    // In particular, never reflect a NetBIOS broadcast from
                    // a newly created Windows adapter back into its own TUN.
                    if !ip::unicast(meta.src)
                        || !ip::unicast(meta.dst)
                        || broadcast.is_some_and(|b| b == meta.src || b == meta.dst)
                    {
                        continue;
                    }
                    let now = Instant::now();
                    if !aggregate && n > mtu && (meta.df || meta.src.is_ipv6()) {
                        if let Some(reply) = controls.error(packet, Some(mtu), now) {
                            #[cfg(windows)]
                            drop(received);
                            self.control.send(&reply).await?;
                        }
                        continue;
                    }
                    let fragmented = meta.fragment.is_some();
                    if fragmented {
                        let Some(complete) = assembler.push(packet, meta, now) else {
                            continue;
                        };
                        assembled = complete;
                        packet = assembled.as_mut_slice();
                        let Some(parsed) = ip::Ip::parse(packet, false) else {
                            continue;
                        };
                        meta = parsed;
                    }
                    if matches!(meta.protocol, 1 | 58) {
                        if let Some(reply) =
                            controls.incoming(packet, meta, Some(&mut tcp), &paths, now)
                        {
                            // Local control traffic has no remote transport session to
                            // learn a higher IPv6 PMTU. Use its guaranteed minimum.
                            let limit = if meta.src.is_ipv6() {
                                mtu.min(1280)
                            } else {
                                mtu
                            };
                            #[cfg(windows)]
                            drop(received);
                            transmit(&self.control, &reply, limit, &id).await?;
                        }
                        continue;
                    }
                    if meta.protocol == 17 {
                        if !meta.udp_valid(packet) {
                            continue;
                        }
                        let Some((source, destination)) = meta.ports(packet) else {
                            continue;
                        };
                        let data = &packet[meta.header + 8..];
                        let mut give_turn = false;
                        if let Some(permit) = UdpQueueDrops::reserve(
                            &owner.udp_queue_drops.input,
                            &udp_input,
                            data.len(),
                            64,
                        ) {
                            // The reader and the dispatcher share a task.
                            // Let the dispatcher run before its input fills.
                            let queued = udp_input.max_capacity() - udp_input.capacity();
                            give_turn = data.len() > crate::datagram::BURST_PAYLOAD
                                && queued.is_multiple_of(UDP_FLOW_QUEUE);
                            // Copy a borrowed driver slot before the relay
                            // can await. Reassembled packets are already
                            // owned. Keep the header as spare space for the
                            // selected transport.
                            let packet = if fragmented {
                                Bytes::from(assembled)
                            } else {
                                Bytes::copy_from_slice(packet)
                            };
                            permit.send((
                                source,
                                destination,
                                crate::sniff::Captured {
                                    packet,
                                    offset: meta.header + 8,
                                    can_fragment: fragmented || meta.src.is_ipv4() && !meta.df,
                                },
                            ));
                        }
                        if give_turn {
                            #[cfg(windows)]
                            drop(received);
                            tokio::task::yield_now().await;
                        }
                        continue;
                    }
                    if meta.protocol == 6 {
                        if let Some((stream, source, dest)) =
                            tcp.input(meta, packet, partial, self.control.link(), now, &mut reply)
                        {
                            spawn_tcp(owner, tag, stream, source, dest);
                        }
                        #[cfg(windows)]
                        drop(received);
                        self.control.send_tcp(&mut reply).await?;
                    }
                }
                self.control.flush_tcp(&mut tcp, &mut reply).await?;
            }
        };
        let download = async {
            // One packet at a time is in flight on this writer. Neither the
            // device nor the PMTU table borrows it past send_with_id.
            let mut b = Vec::new();
            while let Some((data, source, destination)) = udp_replies.recv().await {
                let Some(()) = ip::write_udp_packet(&mut b, source, destination, &data) else {
                    continue;
                };
                let identification = id.fetch_add(1, Ordering::Relaxed);
                let mtu = paths.lock().unwrap().sending(
                    (source, destination),
                    &b,
                    self.control.mtu(),
                    identification,
                    Instant::now(),
                );
                send_with_id(&self.control, &b, mtu, identification).await?;
            }
            Ok(())
        };
        tokio::select! {r=upload=>r,r=download=>r,r=self.control.run_redirect(owner,tag)=>r,r=udp_flows(udp_rx,udp_output,ptb_output,owner,tag)=>r}
    }
}

async fn transmit(
    device: &Control,
    b: &[u8],
    mtu: usize,
    id: &std::sync::atomic::AtomicU32,
) -> io::Result<()> {
    if b.len() <= mtu {
        device.send(b).await?;
        return Ok(());
    }
    send_with_id(
        device,
        b,
        mtu,
        id.fetch_add(1, std::sync::atomic::Ordering::Relaxed),
    )
    .await
}

async fn send_with_id(device: &Control, b: &[u8], mtu: usize, id: u32) -> io::Result<()> {
    if b.len() <= mtu {
        device.send(b).await?;
    } else if let Some(packets) = fragments::split(b, mtu, id) {
        for p in packets {
            device.send(&p).await?;
        }
    }
    Ok(())
}

fn spawn_tcp(
    owner: &Arc<Shared>,
    tag: &str,
    stream: tcp::Stream,
    source: SocketAddr,
    dest: SocketAddr,
) {
    let Ok(target) = Target::from_socket(dest) else {
        return;
    };
    let Some(slot) = owner.try_slot() else {
        tracing::debug!("TUN TCP admission unavailable");
        return;
    };
    let ctx = owner.clone();
    let tag = tag.to_owned();
    owner.tasks.spawn(async move {
        let _slot = slot;
        // Distinguish an exhausted connection deadline from an interrupted
        // transfer without logging addresses, destinations or packet data.
        let started = tracing::enabled!(tracing::Level::DEBUG).then(std::time::Instant::now);
        let failed = |stage: &'static str, error: &io::Error| {
            if let Some(started) = started {
                tracing::debug!(stage, kind = ?error.kind(),
                    elapsed_ms = started.elapsed().as_millis() as u64, "TUN TCP ended");
            }
        };
        let mut payload = crate::sniff::TcpSource::new(async { Ok(stream) });
        if let Ok(flow) = ctx
            .flow_with(
                &tag,
                &target,
                "tcp",
                None,
                Some(crate::process::Peer::tcp(source, dest)),
                &mut payload,
            )
            .await
            .inspect_err(|e| failed("route", e))
            && let Ok(remote) = flow.open_tcp().await.inspect_err(|e| failed("connect", e))
            && let Ok(stream) = payload.replay().await.inspect_err(|e| failed("replay", e))
        {
            let (stream, prefix) = stream.into_parts();
            tokio::select! {
                _=flow.cancel.cancelled()=>{},
                result=stream.relay(remote,prefix)=>{
                    if let Err(e) = result { failed("relay", &e); }
                },
            }
        }
    });
}
async fn udp_flows(
    mut rx: mpsc::Receiver<(SocketAddr, SocketAddr, crate::sniff::Captured)>,
    back: mpsc::Sender<(Bytes, SocketAddr, SocketAddr)>,
    ptb: mpsc::Sender<(Vec<u8>, usize)>,
    owner: &Arc<Shared>,
    tag: &str,
) -> io::Result<()> {
    struct Sink {
        tx: mpsc::Sender<crate::sniff::Captured>,
        normal_limit: usize,
        stalled: bool,
    }
    let mut flows: HashMap<(SocketAddr, SocketAddr), Sink> = HashMap::new();
    let mut jobs = JoinSet::new();
    loop {
        let packet = tokio::select! {
            _ = jobs.join_next(), if !jobs.is_empty() => {
                flows.retain(|_, s| !s.tx.is_closed());
                continue;
            }
            packet = rx.recv() => packet,
        };
        let Some((source, dest, data)) = packet else {
            return Ok(());
        };
        let key = (source, dest);
        if let Some(sink) = flows.get_mut(&key).filter(|s| !s.tx.is_closed()) {
            let len = data.packet.len() - data.offset;
            UdpQueueDrops::yield_on_burst(&sink.tx, len, sink.normal_limit, &mut sink.stalled)
                .await;
            UdpQueueDrops::enqueue_flow(
                &owner.udp_queue_drops.to_flow,
                &sink.tx,
                data,
                len,
                sink.normal_limit,
            );
            continue;
        }
        flows.retain(|_, s| !s.tx.is_closed());
        if flows.len() >= 256 {
            continue;
        }
        let Ok(dst) = Target::from_socket(dest) else {
            continue;
        };
        // A live flow retains the profile under which it was opened.
        let normal_limit = match owner.optimisation() {
            Optimisation::Client => UDP_FLOW_QUEUE,
            Optimisation::Server => 32,
        };
        let (tx, packets) = mpsc::channel(UDP_BURST_QUEUE);
        let _ = tx.try_send(data);
        flows.insert(
            key,
            Sink {
                tx,
                normal_limit,
                stalled: false,
            },
        );
        let back = back.clone();
        let ptb = ptb.clone();
        let ctx = owner.clone();
        let tag = tag.to_owned();
        jobs.spawn(async move {
            let mut packets = crate::sniff::UdpPackets::tun(packets);
            let peer = crate::process::Peer {
                source,
                destination: dest,
                network: "udp",
            };
            let Ok(flow) = ctx
                .flow_with(&tag, &dst, "udp", None, Some(peer), &mut packets)
                .await
            else {
                return;
            };
            // A VLESS stream can stop reading at a frame boundary while its
            // writer catches up. Don't drop replies just because forward and
            // respond share one task. Other transports must stay nonblocking.
            let stream = flow
                .out()
                .is_some_and(|out| out.kind == OutboundKind::Vless);
            let (send, mut replies) =
                mpsc::channel::<Bytes>(if stream { 4 } else { UDP_BURST_QUEUE });
            let sink = if stream {
                crate::datagram::Replies::Backpressure(send)
            } else {
                crate::datagram::Replies::DropWhenFull(send)
            };
            let respond = async {
                let mut stalled = false;
                while let Some(data) = replies.recv().await {
                    if stream {
                        UdpQueueDrops::yield_on_burst(&back, data.len(), 32, &mut stalled).await;
                    }
                    if let Some(permit) =
                        UdpQueueDrops::reserve(&ctx.udp_queue_drops.output, &back, data.len(), 32)
                    {
                        permit.send((data, dest, source));
                    }
                }
                Ok(())
            };
            let relay = forward(&flow, &dst, packets, sink, Some(ptb));
            tokio::select! {
                _ = flow.cancel.cancelled() => {}
                _ = crate::datagram::drain_replies(relay, respond) => {}
            }
        });
    }
}
