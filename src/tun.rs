pub(crate) mod direct_mtu;
mod fragments;
#[cfg(target_os = "linux")]
mod gro;
mod icmp;
mod ip;
use bytes::Bytes;
use futures_util::{SinkExt, StreamExt};
use ipnet::IpNet;
use netstack_smoltcp::{Runner, Stack, StackBuilder, TcpListener};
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

use crate::{
    config::{Inbound, Optimisation},
    datagram::{Packet, UDP_FLOW_QUEUE, UdpQueueDrops, forward},
    engine::Shared,
    wire::{Target, invalid},
};

pub(crate) struct Prepared {
    control: Arc<Control>,
    stack: Stack,
    runner: Option<Runner>,
    tcp: Option<TcpListener>,
    system: Option<crate::system_stack::System>,
    addresses: Vec<IpNet>,
}

// The data-plane task owns this handle. The Engine keeps a weak reference so TUN
// state and privileged routing resources are released as soon as the task ends.
pub(crate) struct Control {
    routes: Mutex<Option<crate::platform::Routes>>,
    device: AsyncDevice,
    mtu: AtomicU16,
    external: bool,
    #[cfg(target_os = "linux")]
    offload: Option<Optimisation>,
    #[cfg(target_os = "linux")]
    redirect: tokio::sync::watch::Sender<Option<Arc<crate::platform::Redirect>>>,
}

struct Received {
    len: usize,
    #[cfg(target_os = "linux")]
    gso: Option<gro::TcpGso>,
}

impl Received {
    fn plain(len: usize) -> Self {
        Self {
            len,
            #[cfg(target_os = "linux")]
            gso: None,
        }
    }
}

impl Control {
    #[cfg(any(windows, target_os = "linux"))]
    pub(crate) fn is_external(&self) -> bool {
        self.external
    }

    async fn recv(&self, packet: &mut [u8]) -> io::Result<Received> {
        #[cfg(target_os = "linux")]
        if self.offload.is_some() {
            return gro::recv(&self.device, packet).await;
        }
        self.device.recv(packet).await.map(Received::plain)
    }

    async fn send(&self, packet: &[u8]) -> io::Result<()> {
        #[cfg(target_os = "linux")]
        if self.offload.is_some() {
            return gro::send(&self.device, packet).await;
        }
        self.device.send(packet).await.map(|_| ())
    }

    pub fn can_update(&self, before: &Inbound, after: &Inbound) -> bool {
        if self.external || before.kind != "tun" {
            return false;
        }
        #[cfg(windows)]
        if before.auto_route
            && before.address.iter().any(|net| net.addr().is_ipv4())
            && crate::system_stack::control_peer(&before.address, false).is_none()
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
fn create_device(name: &str, optimisation: Optimisation) -> io::Result<AsyncDevice> {
    // Never pass a user-supplied alias to the tun-rs constructor: it may
    // attach to an existing Wintun adapter. Rename only the handle we created.
    let dll = std::env::current_exe()?.with_file_name("wintun.dll");
    let dll = dll
        .to_str()
        .ok_or_else(|| invalid("invalid Wintun DLL path"))?;
    // Both capacities passed parallel HTTPS on VM105. Smaller rings saved RAM,
    // while larger rings provided more throughput.
    let ring_capacity = match optimisation {
        Optimisation::Client => 8 * 1024 * 1024,
        Optimisation::Server => 16 * 1024 * 1024,
    };
    let device = tun_rs::DeviceBuilder::new()
        .ring_capacity(ring_capacity)
        .wintun_file(dll.to_owned())
        .build_async()?;
    if !name.is_empty() {
        crate::platform::rename_interface(&device, name)?;
    }
    Ok(device)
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
        let mtu = usize::from(cfg.mtu);
        // Windows sends NetBIOS to the subnet broadcast. Forwarding it as unicast
        // can send it straight back through the same virtual interface.
        let broadcast = cfg.address.iter().find_map(|prefix| match prefix {
            IpNet::V4(net) if net.prefix_len() <= 30 => Some(std::net::IpAddr::V4(net.broadcast())),
            _ => None,
        });
        let (stack, runner, _, tcp) = StackBuilder::default()
            .add_ip_filter_fn(move |source, destination| {
                Some(*source) != broadcast && Some(*destination) != broadcast
            })
            .enable_tcp(cfg.stack != "system")
            .enable_udp(false)
            .tcp_recv_buffer_size(65536)
            .tcp_send_buffer_size(65536)
            .mtu(mtu)
            .build()?;
        let external = supplied.is_some();
        #[cfg(target_os = "linux")]
        let mut offload = None;
        let device = if let Some(device) = supplied {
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
            let device = if cfg.stack == "system" {
                if let Some(device) = gro::open(&cfg.interface_name)? {
                    offload = Some(optimisation);
                    tracing::debug!(
                        gro = optimisation == Optimisation::Server,
                        "Linux TUN TCP GSO enabled"
                    );
                    device
                } else {
                    tracing::debug!("Linux TUN offload unavailable");
                    create_device(&cfg.interface_name, optimisation)?
                }
            } else {
                create_device(&cfg.interface_name, optimisation)?
            };
            #[cfg(not(target_os = "linux"))]
            let device = create_device(&cfg.interface_name, optimisation)?;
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
            device.enabled(true)?;
            device
        };
        let system = if cfg.stack == "system" {
            Some(
                crate::system_stack::System::bind(
                    &cfg.address,
                    &device.name()?,
                    device.if_index()?,
                    match optimisation {
                        Optimisation::Client => 4096,
                        Optimisation::Server => 16_384,
                    },
                )
                .await?,
            )
        } else {
            None
        };
        let routes = if cfg.auto_route || cfg.dns_mode != "disabled" {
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
                device,
                mtu: AtomicU16::new(cfg.mtu),
                external,
                #[cfg(target_os = "linux")]
                offload,
                #[cfg(target_os = "linux")]
                redirect,
            }),
            stack,
            runner,
            tcp,
            system,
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
        let (mut packets, mut out) = self.stack.split();
        let tcp = self.tcp;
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
        let (udp_input, udp_rx) = mpsc::channel(64);
        let (udp_output, mut udp_replies) = mpsc::channel::<(Bytes, SocketAddr, SocketAddr)>(32);
        let (ptb_output, mut ptb_rx) = mpsc::channel::<(Vec<u8>, usize)>(32);
        let mut controls = icmp::Controls::new(&self.addresses);
        let mut assembler = fragments::Reassembly::default();
        // Read a complete non-jumbo IP packet even when the OS supplies an
        // oversized frame. Never base a PTB on a truncated device read.
        let mut buf = vec![0; 65535 + 40];
        let upload = async {
            let mut lookahead = None;
            #[cfg(target_os = "linux")]
            let mut batch =
                (self.control.offload == Some(Optimisation::Server)).then(gro::Batch::default);
            let mut sweep = tokio::time::interval(Duration::from_secs(1));
            sweep.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            loop {
                let received = if let Some(frame) = lookahead.take() {
                    frame
                } else {
                    tokio::select! {
                        n=self.control.recv(&mut buf)=>n?,
                        Some((quote,mtu))=ptb_rx.recv()=>{
                            if let Some(reply)=controls.error(&quote,Some(mtu),Instant::now()){self.control.send(&reply).await?;}
                            continue;
                        }
                        _=sweep.tick()=>{
                            let now=Instant::now();
                            for quote in assembler.expire(now){
                                if let Some(reply)=controls.error(&quote,None,now){self.control.send(&reply).await?;}
                            }
                            continue;
                        }
                    }
                };
                let n = received.len;
                if n == 0 {
                    continue;
                }
                let mtu = self.control.mtu();
                let mut packet = &mut buf[..n];
                if let Some(system) = &self.system {
                    #[cfg(target_os = "linux")]
                    if let Some(gso) = received.gso.and_then(|gso| gso.fit_mtu(packet, mtu)) {
                        system.receive_gso(n);
                        // This is a set of TCP segments, not an oversized IP packet.
                        // Preserve the usual address, mapping and checksum checks.
                        if matches!(
                            system.translate_gso(packet, gso.partial_start()),
                            crate::system_stack::Action::Inject
                        ) {
                            gso.send(&self.control.device, packet).await?;
                            system.sent();
                        }
                        continue;
                    }
                    system.receive(n, mtu);
                }
                // Keep the normal TCP path allocation-free and retain its existing
                // option/checksum validation. Other traffic needs L3 control processing.
                let plain_tcp = is_plain_tcp(packet, mtu);
                let mut assembled;
                if !plain_tcp {
                    let Some(mut meta) = ip::Ip::parse(packet, false) else {
                        continue;
                    };
                    if !ip::unicast(meta.src) || !ip::unicast(meta.dst) || self.addresses.iter().any(|a|matches!(a,IpNet::V4(net) if net.prefix_len()<=30 && (std::net::IpAddr::V4(net.broadcast())==meta.src || std::net::IpAddr::V4(net.broadcast())==meta.dst))){continue;}
                    let now = Instant::now();
                    if n > mtu && (meta.df || meta.src.is_ipv6()) {
                        if let Some(reply) = controls.error(packet, Some(mtu), now) {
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
                            controls.incoming(packet, meta, self.system.as_ref(), &paths, now)
                        {
                            // Local control traffic has no remote transport session to
                            // learn a higher IPv6 PMTU. Use its guaranteed minimum.
                            let limit = if meta.src.is_ipv6() {
                                mtu.min(1280)
                            } else {
                                mtu
                            };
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
                        match udp_input.try_reserve() {
                            Ok(permit) => {
                                let data = Bytes::copy_from_slice(&packet[meta.header + 8..]);
                                let bytes = packet[..packet.len().min(if meta.src.is_ipv4() {
                                    548
                                } else {
                                    1232
                                })]
                                    .to_vec();
                                let can_fragment = fragmented || meta.src.is_ipv4() && !meta.df;
                                permit.send((
                                    source,
                                    destination,
                                    (
                                        data,
                                        crate::sniff::IpQuote {
                                            bytes,
                                            can_fragment,
                                        },
                                    ),
                                ));
                            }
                            Err(error) => UdpQueueDrops::count(&owner.udp_queue_drops.input, error),
                        }
                        continue;
                    }
                }
                if let Some(system) = &self.system {
                    match system.translate(packet) {
                        crate::system_stack::Action::Inject => {
                            #[cfg(target_os = "linux")]
                            if let Some(batch) = batch.as_mut().filter(|_| plain_tcp) {
                                batch.push(packet);
                                // Drain only packets already ready. Stop at a non-TCP
                                // frame so it keeps the original control/UDP path.
                                for _ in 1..gro::BATCH_SIZE {
                                    match gro::try_recv(&self.control.device, &mut buf) {
                                        Ok(frame)
                                            if frame.gso.is_none()
                                                && is_plain_tcp(&buf[..frame.len], mtu) =>
                                        {
                                            let n = frame.len;
                                            system.receive(n, mtu);
                                            if matches!(
                                                system.translate(&mut buf[..n]),
                                                crate::system_stack::Action::Inject
                                            ) {
                                                batch.push(&buf[..n]);
                                            }
                                        }
                                        Ok(frame) => {
                                            lookahead = Some(frame);
                                            break;
                                        }
                                        Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                                        Err(e) => return Err(e),
                                    }
                                }
                                system.sent_many(batch.flush(&self.control.device).await?);
                                continue;
                            }
                            transmit(&self.control, packet, mtu, &id).await?;
                            system.sent();
                            continue;
                        }
                        crate::system_stack::Action::Drop => continue,
                        crate::system_stack::Action::Udp => {}
                    }
                }
                match packets.send(packet.to_vec()).await {
                    Err(e) if e.kind() == io::ErrorKind::InvalidInput => continue,
                    result => result?,
                }
            }
        };
        let download = async {
            loop {
                tokio::select! {
                    packet=out.next(),if self.system.is_none()=>{
                        let Some(packet)=packet else{return Ok(())};
                        transmit(&self.control,&packet?,self.control.mtu(),&id).await?;
                    }
                    Some((data,source,destination))=udp_replies.recv()=>{
                        let Some(b)=ip::udp_packet(source,destination,&data)else{continue};
                        let Some(meta)=ip::Ip::parse(&b,false)else{continue};
                        let identification=id.fetch_add(1,Ordering::Relaxed);
                        let mtu=paths.lock().unwrap().sending(meta,&b,self.control.mtu(),identification,Instant::now());
                        send_with_id(&self.control,&b,mtu,identification).await?;
                    }
                }
            }
        };
        let connections = async {
            if let Some(system) = &self.system {
                return system.run(owner, tag).await;
            }
            let mut tcp = tcp.ok_or_else(|| invalid("missing TCP stack"))?;
            while let Some((stream, source, dest)) = tcp.next().await {
                spawn_tcp(owner, tag, stream, source, dest, None);
            }
            Ok(())
        };
        let runner = async {
            match self.runner {
                Some(runner) => runner.await,
                None => std::future::pending().await,
            }
        };
        tokio::select! {r=upload=>r,r=download=>r,r=runner=>r,r=self.control.run_redirect(owner,tag)=>r,r=connections=>r,r=udp_flows(udp_rx,udp_output,ptb_output,owner,tag)=>r}
    }
}

fn is_plain_tcp(packet: &[u8], mtu: usize) -> bool {
    let n = packet.len();
    n <= mtu
        && (n >= 20
            && packet[0] >> 4 == 4
            && packet[9] == 6
            && ip::u16be(&packet[6..8]) & 0x3fff == 0
            || n >= 40 && packet[0] >> 4 == 6 && packet[6] == 6)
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

pub(crate) fn spawn_tcp(
    owner: &Arc<Shared>,
    tag: &str,
    stream: impl crate::engine::IoStream + 'static,
    source: SocketAddr,
    dest: SocketAddr,
    lease: Option<crate::system_stack::Lease>,
) {
    let Ok(target) = Target::new(&dest.ip().to_string(), dest.port()) else {
        return;
    };
    let Some(slot) = owner.try_slot() else {
        return;
    };
    let ctx = owner.clone();
    let tag = tag.to_owned();
    owner.tasks.spawn(async move {
        let _slot = slot;
        let _lease = lease;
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
            && let Ok(remote) = flow.open_tcp().await
            && let Ok(stream) = payload.replay().await
        {
            let _ = flow.relay(stream, remote).await;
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
    let mut flows: HashMap<(SocketAddr, SocketAddr), mpsc::Sender<crate::sniff::Captured>> =
        HashMap::new();
    let mut jobs = JoinSet::new();
    loop {
        tokio::select! {
            _=jobs.join_next(),if !jobs.is_empty()=>{flows.retain(|_,s|!s.is_closed());}
            packet=rx.recv()=>{
                let Some((source,dest,data))=packet else{return Ok(())};
                let key=(source,dest);
                if let Some(s)=flows.get(&key).filter(|s|!s.is_closed()){
                    let len=data.0.len();
                    UdpQueueDrops::enqueue(&owner.udp_queue_drops.to_flow,s,data,len);
                    continue;
                }
                flows.retain(|_,s|!s.is_closed());
                if flows.len()>=256{continue;}
                let Ok(dst)=Target::new(&dest.ip().to_string(),dest.port()) else{continue};
                let capacity = match owner.optimisation() {
                    Optimisation::Client => UDP_FLOW_QUEUE,
                    Optimisation::Server => 32,
                };
                let (s,r)=mpsc::channel(capacity);let _=s.try_send(data);flows.insert(key,s);
                let back=back.clone();let ptb=ptb.clone();
                let ctx=owner.clone();let tag=tag.to_owned();
                jobs.spawn(async move{
                    let mut packets=crate::sniff::UdpPackets::tun(r);
                    let peer=crate::process::Peer{source,destination:dest,network:"udp"};
                    let Ok(flow)=ctx.flow_with(&tag,&dst,"udp",None,Some(peer),&mut packets).await else {return};
                    let (s,mut replies)=mpsc::channel::<Packet>(UDP_FLOW_QUEUE);
                    let respond=async{
                        while let Some((_,data))=replies.recv().await{
                            if let Err(error)=back.try_send((data,dest,source)){UdpQueueDrops::count(&ctx.udp_queue_drops.output,error);}
                        }
                    };
                    tokio::select!{_=flow.cancel.cancelled()=>{},_=forward(&flow,&dst,packets,s,Some(ptb))=>{},_=respond=>{}}
                });
            }
        }
    }
}
