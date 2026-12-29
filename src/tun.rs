pub(crate) mod direct_mtu;
#[cfg(target_os = "linux")]
mod gro;
mod relay;
#[cfg(windows)]
mod wintun;
use bytes::Bytes;
pub(crate) use hopium_netstack::control_peer;
use hopium_netstack::{Incoming, Limits, Link, Output, Stack};
use ipnet::IpNet;
use std::{
    collections::HashMap,
    io,
    net::SocketAddr,
    sync::{
        Arc, Mutex,
        atomic::{AtomicU16, Ordering},
    },
    time::Instant,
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

fn tcp_limits(mode: Optimisation) -> Limits {
    match mode {
        Optimisation::Client => Limits {
            rx_limit: 512 * 1024,
            // Wintun shares a transmit ring across all connections.
            tx_limit: if cfg!(windows) {
                128 * 1024
            } else {
                512 * 1024
            },
            scale: 4,
            flows: 4096,
            memory: 64 * 1024 * 1024,
        },
        Optimisation::Server => Limits {
            rx_limit: 2 * 1024 * 1024,
            tx_limit: 2 * 1024 * 1024,
            scale: 6,
            flows: 16384,
            memory: 256 * 1024 * 1024,
        },
    }
}

pub(crate) struct Prepared {
    control: Arc<Control>,
    stack: Stack,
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
    offload: hopium_netstack::RxOffload,
}

#[cfg(not(windows))]
impl Received {
    fn plain(len: usize) -> Self {
        Self {
            len,
            #[cfg(target_os = "linux")]
            offload: Default::default(),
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
        if self.device.send(packet).await? != packet.len() {
            return Err(io::ErrorKind::WriteZero.into());
        }
        Ok(())
    }

    fn link(&self) -> Link {
        #[cfg(target_os = "linux")]
        let segments = match self.offload {
            Some(Optimisation::Server) => 48,
            Some(Optimisation::Client) => 24,
            None => 1,
        };
        #[cfg(not(target_os = "linux"))]
        let segments = 1;
        Link::new(self.mtu.load(Ordering::Acquire))
            .expect("validated TUN MTU")
            .with_tcp_gso(segments)
    }

    fn output(&self) -> Output<'_> {
        #[cfg(target_os = "linux")]
        if self.offload.is_some() {
            return Output::with_writer(self);
        }
        #[cfg(windows)]
        if let Some(session) = &self.session {
            return Output::with_writer(session);
        }
        Output::default()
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
    async fn send_output(&self, out: &Output<'_>) -> io::Result<()> {
        for packet in out.packets() {
            if let Some(mss) = packet.gso {
                #[cfg(target_os = "linux")]
                if self.offload.is_some() {
                    gro::send_tcp(&self.device, packet.bytes, mss).await?;
                    continue;
                }
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("TCP GSO (MSS {mss}) on a plain device"),
                ));
            }
            self.send(packet.bytes).await?;
        }
        Ok(())
    }

    async fn flush(&self, stack: &mut Stack, reply: &mut Output<'_>) -> io::Result<()> {
        // Bound each turn so a bulk stream cannot monopolize the device.
        for _ in 0..16 {
            if !stack.poll(self.link(), Instant::now(), reply) {
                break;
            }
            if !reply.is_empty() {
                self.send_output(reply).await?;
            }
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

// Linux UAPI if_tun.h. Older kernels and restricted descriptors keep
// the previous creation flags. Never apply this to an adopted interface.
#[cfg(target_os = "linux")]
const IFF_BACKPRESSURE: u32 = 0x0080;

#[cfg(target_os = "linux")]
fn linux_tun_features(fd: &impl std::os::fd::AsRawFd) -> u32 {
    let mut features = 0u32;
    // TUNGETFEATURES writes one unsigned int on a /dev/net/tun descriptor.
    if unsafe { libc::ioctl(fd.as_raw_fd(), libc::TUNGETFEATURES, &mut features) } < 0 {
        features = 0;
    }
    features
}

#[cfg(target_os = "linux")]
fn new_linux_tun_flags(features: u32) -> libc::c_short {
    let flags = libc::IFF_TUN | libc::IFF_NO_PI | libc::IFF_TUN_EXCL;
    (flags | ((features & IFF_BACKPRESSURE) as i32)) as _
}

#[cfg(all(test, target_os = "linux"))]
#[test]
fn linux_tun_requests_only_supported_backpressure_and_exclusive_l3() {
    let required = libc::IFF_TUN | libc::IFF_NO_PI | libc::IFF_TUN_EXCL;
    for (available, add) in [(0, 0), (0x7173, 0), (0x71f3, 0x80), (u32::MAX, 0x80)] {
        let flags = i32::from(new_linux_tun_flags(available)) & 0xffff;
        assert_eq!(flags, required | add);
        assert_eq!(
            flags & (libc::IFF_TAP | libc::IFF_VNET_HDR | libc::IFF_MULTI_QUEUE),
            0
        );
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
    // Stop the driver queue when the read ring fills so the existing
    // qdisc can schedule the next frame once the reader catches up.
    let features = linux_tun_features(&fd);
    req.ifr_ifru.ifru_flags = new_linux_tun_flags(features);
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
        let stack = Stack::new(&cfg.address, tcp_limits(optimisation), Instant::now())?;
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
            stack,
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
        let mut stack = self.stack;
        let udp = stack.udp_sender();
        let (udp_input, udp_rx) = mpsc::channel(UDP_BURST_QUEUE);
        let (udp_output, mut udp_replies) =
            mpsc::channel::<(Bytes, SocketAddr, SocketAddr)>(UDP_BURST_QUEUE);
        let (ptb_output, mut ptb_rx) = mpsc::channel::<(Vec<u8>, usize)>(32);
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
            let mut reply = self.control.output();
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
                            _ = stack.ready() => self.control.flush(&mut stack, &mut reply).await?,
                            Some((quote, mtu)) = ptb_rx.recv() => {
                                stack.packet_too_big(&quote, mtu, Instant::now(), &mut reply);
                                self.control.send_output(&reply).await?;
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
                    let link = self.control.link();
                    let now = Instant::now();
                    #[cfg(target_os = "linux")]
                    let incoming = stack.input_offloaded(
                        &mut buf[..n],
                        received.offload,
                        link,
                        now,
                        &mut reply,
                    );
                    #[cfg(windows)]
                    let incoming = stack.input(received.bytes(&buf), link, now, &mut reply);
                    #[cfg(not(any(windows, target_os = "linux")))]
                    let incoming = stack.input(&buf[..n], link, now, &mut reply);

                    let mut dispatch_at = None;
                    match incoming {
                        Some(Incoming::Tcp {
                            stream,
                            source,
                            destination,
                        }) => {
                            spawn_tcp(owner, tag, stream, source, destination);
                        }
                        Some(Incoming::Udp(data)) => {
                            let len = data.payload().len();
                            if let Some(permit) = UdpQueueDrops::reserve(
                                &owner.udp_queue_drops.input,
                                &udp_input,
                                len,
                                64,
                            ) {
                                // Only copy an admitted driver frame. A reassembled
                                // datagram already owns its bytes and header space.
                                let queued = udp_input.max_capacity() - udp_input.capacity();
                                if (len > crate::datagram::BURST_PAYLOAD
                                    && queued.is_multiple_of(UDP_FLOW_QUEUE))
                                    || (cfg!(target_os = "linux") && queued == UDP_BURST_QUEUE)
                                {
                                    dispatch_at = Some(queued);
                                }
                                permit.send((
                                    data.source,
                                    data.destination,
                                    crate::sniff::Captured::from(data),
                                ));
                            }
                        }
                        None => {}
                    }
                    // Release the Wintun ring slot before any await.
                    #[cfg(windows)]
                    drop(received);
                    if !reply.is_empty() {
                        self.control.send_output(&reply).await?;
                    }
                    if let Some(queued) = dispatch_at {
                        dispatch_input(&udp_input, queued).await?;
                    }
                }
                self.control.flush(&mut stack, &mut reply).await?;
            }
        };
        let download = async {
            let mut out = Output::default();
            while let Some((data, source, destination)) = udp_replies.recv().await {
                if udp
                    .send(
                        source,
                        destination,
                        &data,
                        self.control.link(),
                        Instant::now(),
                        &mut out,
                    )
                    .is_ok()
                {
                    self.control.send_output(&out).await?;
                }
            }
            Ok(())
        };
        tokio::select! {r=upload=>r,r=download=>r,r=self.control.run_redirect(owner,tag)=>r,r=udp_flows(udp_rx,udp_output,ptb_output,owner,tag)=>r}
    }
}

// The reader and dispatcher are branches of the same select. Just yielding
// can poll the reader again before the dispatcher, even with no room left.
// At full capacity wait for one dequeue from the shared input. This never
// waits on a destination queue. Release the grant before reading a device
// frame so idle input holds no capacity.
async fn dispatch_input<T>(input: &mpsc::Sender<T>, queued: usize) -> io::Result<()> {
    if cfg!(target_os = "linux") && queued == input.max_capacity() {
        drop(
            input
                .reserve()
                .await
                .map_err(|_| io::ErrorKind::BrokenPipe)?,
        );
    } else {
        tokio::task::yield_now().await;
    }
    Ok(())
}

#[cfg(all(test, target_os = "linux"))]
#[tokio::test]
async fn full_input_releases_the_reader_after_one_dispatch_and_cancels_cleanly() {
    use futures_util::poll;
    let (tx, mut rx) = mpsc::channel(UDP_BURST_QUEUE);
    for seq in 0..UDP_BURST_QUEUE {
        tx.try_send(seq).unwrap();
    }
    let turn = dispatch_input(&tx, UDP_BURST_QUEUE);
    tokio::pin!(turn);
    assert!(poll!(turn.as_mut()).is_pending());
    assert_eq!(rx.recv().await, Some(0));
    turn.await.unwrap();
    tx.try_send(UDP_BURST_QUEUE).unwrap();
    {
        let cancelled = dispatch_input(&tx, UDP_BURST_QUEUE);
        tokio::pin!(cancelled);
        assert!(poll!(cancelled.as_mut()).is_pending());
    }
    for seq in 1..=UDP_BURST_QUEUE {
        assert_eq!(rx.recv().await, Some(seq));
    }
    assert_eq!(tx.capacity(), UDP_BURST_QUEUE);
    for seq in 0..UDP_BURST_QUEUE {
        tx.try_send(seq).unwrap();
    }
    let closing = dispatch_input(&tx, UDP_BURST_QUEUE);
    tokio::pin!(closing);
    assert!(poll!(closing.as_mut()).is_pending());
    drop(rx);
    assert_eq!(closing.await.unwrap_err().kind(), io::ErrorKind::BrokenPipe);
    assert_eq!(
        dispatch_input(&tx, UDP_BURST_QUEUE)
            .await
            .unwrap_err()
            .kind(),
        io::ErrorKind::BrokenPipe
    );
}

fn spawn_tcp(
    owner: &Arc<Shared>,
    tag: &str,
    stream: hopium_netstack::Stream,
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
                result=relay::run(stream,remote,prefix)=>{
                    if let Err(e) = result { failed("relay", &e); }
                },
            }
        }
    });
}
// Run newly ready upload work before the next device packet. Sustained
// large replies and bursts of small device packets need independent polls
// even when the device is busy. Hand off the same pinned future, just once.
async fn start_udp_flow<F: std::future::Future<Output = ()>>(
    worker: F,
    split: Arc<std::sync::atomic::AtomicBool>,
) -> Option<std::pin::Pin<Box<F>>> {
    let mut work = Box::pin(worker);
    let transfer = std::future::poll_fn(|cx| {
        use std::task::Poll;
        if work.as_mut().poll(cx).is_ready() {
            return Poll::Ready(false);
        }
        if split.load(Ordering::Relaxed) {
            return Poll::Ready(true);
        }
        Poll::Pending
    })
    .await;
    transfer.then_some(work)
}

#[cfg(test)]
#[tokio::test]
async fn reassigned_udp_flow_is_never_restarted_and_can_be_cancelled() {
    use std::sync::atomic::{AtomicBool, AtomicUsize};
    let starts = Arc::new(AtomicUsize::new(0));
    let observed = starts.clone();
    let (release, wait) = tokio::sync::oneshot::channel::<u8>();
    let (done, result) = tokio::sync::oneshot::channel();
    let ready = Arc::new(AtomicBool::new(false));
    let signal = ready.clone();
    let worker = async move {
        observed.fetch_add(1, Ordering::Relaxed);
        signal.store(true, Ordering::Relaxed);
        let token = wait.await.unwrap();
        done.send(token).unwrap();
    };
    let moved = start_udp_flow(worker, ready).await.unwrap();
    let mut jobs = JoinSet::new();
    jobs.spawn(moved);
    tokio::task::yield_now().await;
    release.send(123).unwrap();
    assert_eq!(result.await.unwrap(), 123);
    jobs.join_next().await.unwrap().unwrap();
    assert_eq!(starts.load(Ordering::Relaxed), 1);

    // A worker returning in the same poll must not be polled again.
    assert!(
        start_udp_flow(async {}, Arc::new(AtomicBool::new(true)))
            .await
            .is_none()
    );
    let (tx, rx) = tokio::sync::oneshot::channel::<()>();
    let blocked = async move {
        let _ = rx.await;
    };
    let moved = start_udp_flow(blocked, Arc::new(AtomicBool::new(true)))
        .await
        .unwrap();
    jobs.spawn(moved);
    jobs.shutdown().await;
    assert!(tx.is_closed());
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
        // A series of small packets can consume the whole device poll
        // budget. After one normal flow budget enable parallel processing.
        small_left: usize,
        split: Arc<std::sync::atomic::AtomicBool>,
    }
    let mut flows: HashMap<(SocketAddr, SocketAddr), Sink> = HashMap::new();
    use futures_util::{StreamExt, stream::FuturesUnordered};
    let mut jobs = JoinSet::new();
    let mut starters = FuturesUnordered::new();
    loop {
        let packet = tokio::select! {
            biased;
            Some(next) = starters.next(), if !starters.is_empty()=>{
                if let Some(worker)=next{
                    jobs.spawn(worker);
                }else{
                    flows.retain(|_,s|!s.tx.is_closed());
                }
                continue;
            }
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
            if sink.small_left > 0 && len <= crate::datagram::BURST_PAYLOAD {
                sink.small_left -= 1;
                if sink.small_left == 0 {
                    sink.split.store(true, Ordering::Relaxed);
                }
            }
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
            owner
                .udp_queue_drops
                .tun_flow_limit
                .fetch_add(1, Ordering::Relaxed);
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
        let split = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let small = usize::from(data.packet.len() - data.offset <= crate::datagram::BURST_PAYLOAD);
        let (tx, packets) = mpsc::channel(UDP_BURST_QUEUE);
        let _ = tx.try_send(data);
        flows.insert(
            key,
            Sink {
                tx,
                normal_limit,
                stalled: false,
                small_left: UDP_FLOW_QUEUE - small,
                split: split.clone(),
            },
        );
        let back = back.clone();
        let ptb = ptb.clone();
        let ctx = owner.clone();
        let tag = tag.to_owned();

        let needs_worker = split.clone();
        let task = async move {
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
                // Only unreliable delivery needs an independent worker for
                // ordinary-sized bursts. A stream can stop at frame boundaries.
                let mut initial = if stream { 0 } else { UDP_FLOW_QUEUE };
                while let Some(data) = replies.recv().await {
                    if initial > 0 && data.len() > crate::datagram::BURST_PAYLOAD {
                        initial -= 1;
                        if initial == 0 {
                            needs_worker.store(true, Ordering::Relaxed);
                        }
                    }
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
        };
        starters.push(start_udp_flow(task, split));
    }
}

#[cfg(test)]
#[tokio::test]
async fn udp_ready_flow_progresses_when_tun_is_repolled_between_packets() {
    use crate::{Config, Engine};
    use std::pin::pin;
    use tokio::{
        net::UdpSocket,
        time::{Duration, timeout},
    };
    let engine = Engine::start(
        Config::builder()
            .outbound("test-direct", crate::options::Outbound::direct())
            .build()
            .unwrap(),
    )
    .await
    .unwrap();
    let app = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let source = "192.0.2.3:12345".parse::<SocketAddr>().unwrap();
    let dest = app.local_addr().unwrap();
    let (input, rx) = mpsc::channel(UDP_BURST_QUEUE);
    let (output, mut replies) = mpsc::channel(UDP_BURST_QUEUE);
    let (ptb, _icmp) = mpsc::channel(32);
    let run = async {
        let push = |n: u8| {
            let data = crate::sniff::Captured {
                packet: Bytes::from(vec![n; 1200]),
                offset: 0,
                can_fragment: false,
            };
            assert!(input.try_send((source, dest, data)).is_ok());
        };
        let mut job = pin!(udp_flows(rx, output, ptb, &engine.shared, "test"));
        let mut buf = [0u8; 2048];
        push(0);
        let remote = tokio::select! {
            result=&mut job=>panic!("dispatcher stopped {result:?}"),
            result=app.recv_from(&mut buf)=>{let(n,remote)=result.unwrap();assert_eq!(n,1200);remote}
        };
        // The surrounding select can be woken again by TUN or TCP work.
        // Re-polling it need not have run an independently spawned worker.
        for n in 1..=UDP_FLOW_QUEUE * 2 {
            push(n as u8);
        }
        for _ in 0..UDP_FLOW_QUEUE * 2 {
            assert!(futures_util::poll!(&mut job).is_pending());
            if input.capacity() == UDP_BURST_QUEUE {
                break;
            }
        }
        let lost = engine
            .shared
            .udp_queue_drops
            .to_flow
            .load(Ordering::Relaxed);
        assert_eq!(lost, 0, "ready datagram worker was skipped");
        for n in 1..=UDP_FLOW_QUEUE * 2 {
            tokio::select! {
                result=&mut job=>panic!("dispatcher stopped {result:?}"),
                result=app.recv_from(&mut buf)=>{
                    let (len,peer)=result.unwrap();
                    assert_eq!(remote,peer);assert_eq!(len,1200);
                    assert!(buf[..len].iter().all(|&b|b==n as u8));
                }
            }
        }
        app.send_to(b"reply", remote).await.unwrap();
        tokio::select! {
            result=&mut job=>panic!("dispatcher stopped {result:?}"),
            result=replies.recv()=>{let(data,from,to)=result.unwrap();assert_eq!((from,to),(dest,source));assert_eq!(data.as_ref(),b"reply");}
        }
        drop(input);
        job.await.unwrap();
    };
    timeout(Duration::from_secs(5), run).await.unwrap();
    engine.shutdown().await;
}

#[cfg(test)]
#[tokio::test]
async fn tun_udp_pair_limit_counts_only_rejected_packets_and_reuses_space() {
    use crate::{Config, Engine, options::Outbound};
    use tokio::{
        net::UdpSocket,
        time::{Duration, timeout},
    };

    let engine = Engine::start(
        Config::builder()
            .outbound("direct", Outbound::direct())
            .build()
            .unwrap(),
    )
    .await
    .unwrap();
    let dst = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let target = dst.local_addr().unwrap();
    let (input, rx) = mpsc::channel(4);
    let (output, _replies) = mpsc::channel(4);
    let (ptb, _icmp) = mpsc::channel(4);
    let owner = engine.shared.clone();
    let mut dispatcher =
        tokio::spawn(async move { udp_flows(rx, output, ptb, &owner, "test").await });
    let send = |id: u16| {
        let captured = crate::sniff::Captured {
            packet: Bytes::copy_from_slice(&id.to_be_bytes()),
            offset: 0,
            can_fragment: false,
        };
        input
            .try_send((SocketAddr::from(([192, 0, 2, 1], id)), target, captured))
            .unwrap();
    };
    let receive = |id: u16| {
        let dst = &dst;
        async move {
            let mut buf = [0; 8];
            let (n, peer) = dst.recv_from(&mut buf).await.unwrap();
            assert_eq!(&buf[..n], &id.to_be_bytes());
            peer
        }
    };
    let drops = &engine.shared.udp_queue_drops;
    let check = async {
        send(1);
        receive(1).await;
        let oldest = engine.connections()[0].id;
        let mut peers = Vec::new();
        for id in 2..=256 {
            send(id);
            peers.push(receive(id).await);
            assert_eq!(engine.status().connections, usize::from(id));
        }
        assert_eq!(drops.tun_flow_limit.load(Ordering::Relaxed), 0);
        // A packet on an established pair is an ordered barrier for the
        // preceding rejected packet and must reuse the same UDP socket.
        send(257);
        send(256);
        assert_eq!(receive(256).await, peers[254]);
        assert_eq!(engine.status().connections, 256);
        assert_eq!(drops.tun_flow_limit.load(Ordering::Relaxed), 1);
        assert!(engine.close(oldest));
        while engine.status().connections == 256 {
            tokio::task::yield_now().await;
        }
        assert_eq!(engine.status().connections, 255);
        send(257);
        receive(257).await;
        for (i, peer) in peers.into_iter().enumerate() {
            let id = i as u16 + 2;
            send(id);
            assert_eq!(receive(id).await, peer);
        }
        assert_eq!(engine.status().connections, 256);
        assert_eq!(drops.tun_flow_limit.load(Ordering::Relaxed), 1);
        for counter in [
            &drops.input,
            &drops.to_flow,
            &drops.to_client,
            &drops.output,
        ] {
            assert_eq!(counter.load(Ordering::Relaxed), 0);
        }
    };
    tokio::select! {
        res=&mut dispatcher=>panic!("dispatcher stopped {res:?}"),
        res=timeout(Duration::from_secs(10), check)=>res.unwrap(),
    }
    drop(input);
    dispatcher.await.unwrap().unwrap();
    engine.shutdown().await;
}

#[cfg(test)]
#[tokio::test]
async fn tun_udp_keeps_addresses_separate_and_releases_workers_on_cancel() {
    use crate::{Config, Engine};
    use std::pin::pin;
    use tokio::{
        net::UdpSocket,
        time::{Duration, timeout},
    };
    let engine = Engine::start(
        Config::builder()
            .outbound("test-direct", crate::options::Outbound::direct())
            .build()
            .unwrap(),
    )
    .await
    .unwrap();
    let a = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let b = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let client: SocketAddr = "192.0.2.3:12345".parse().unwrap();
    let left = a.local_addr().unwrap();
    let right = b.local_addr().unwrap();
    let (input, rx) = mpsc::channel(UDP_BURST_QUEUE);
    let (output, mut replies) = mpsc::channel(UDP_BURST_QUEUE);
    let (ptb, _icmp) = mpsc::channel(32);
    let run = async {
        let mut job = pin!(udp_flows(rx, output, ptb, &engine.shared, "test"));
        let send = |dest: SocketAddr, n: u8| {
            let packet = crate::sniff::Captured {
                packet: Bytes::from(vec![n; 1200]),
                offset: 0,
                can_fragment: false,
            };
            assert!(input.try_send((client, dest, packet)).is_ok());
        };
        let mut buf = [0u8; 1232];
        send(left, 42);
        let one = tokio::select! {
            result=&mut job=>panic!("dispatcher stopped {result:?}"),
            result=a.recv_from(&mut buf)=>{let(n,p)=result.unwrap();assert_eq!((n,buf[0]),(1200,42));p}
        };
        // One destination stays silent until the second has replied.
        send(right, 43);
        let two = tokio::select! {
            result=&mut job=>panic!("dispatcher stopped {result:?}"),
            result=b.recv_from(&mut buf)=>{let(n,p)=result.unwrap();assert_eq!((n,buf[0]),(1200,43));p}
        };
        assert_ne!(one, two);
        for (peer, tcpip, from, seq) in [(&b, two, right, 43u8), (&a, one, left, 42u8)] {
            peer.send_to(&[seq; 160], tcpip).await.unwrap();
            tokio::select! {
                result=&mut job=>panic!("dispatcher stopped {result:?}"),
                value=replies.recv()=>{
                    let(data,sender,to)=value.unwrap();
                    assert_eq!((sender,to),(from,client));
                    assert_eq!(data.as_ref(),&[seq;160]);
                }
            }
        }
        // Both workers are waiting for more packets at cancellation.
        (one, two)
    };
    let (first, second) = timeout(Duration::from_secs(5), run).await.unwrap();
    assert!(input.is_closed());
    let _a = UdpSocket::bind(first).await.unwrap();
    let _b = UdpSocket::bind(second).await.unwrap();
    engine.shutdown().await;
}

#[cfg(test)]
#[tokio::test]
async fn tun_reply_burst_crosses_the_handoff_on_the_same_socket() {
    exercise_handoff(false).await;
}

#[cfg(test)]
#[tokio::test]
async fn tun_small_outbound_burst_crosses_the_handoff_on_the_same_socket() {
    exercise_handoff(true).await;
}

#[cfg(test)]
async fn exercise_handoff(outbound: bool) {
    use crate::{Config, Engine};
    use std::pin::pin;
    use tokio::{
        net::UdpSocket,
        time::{Duration, timeout},
    };
    let engine = Engine::start(
        Config::builder()
            .outbound("test-direct", crate::options::Outbound::direct())
            .build()
            .unwrap(),
    )
    .await
    .unwrap();
    let app = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let source = "192.0.2.3:12345".parse::<SocketAddr>().unwrap();
    let dest = app.local_addr().unwrap();
    let (input, rx) = mpsc::channel(UDP_BURST_QUEUE);
    let (output, mut replies) = mpsc::channel(UDP_BURST_QUEUE);
    let (ptb, _icmp) = mpsc::channel(32);
    let run = async {
        let mut job = pin!(udp_flows(rx, output, ptb, &engine.shared, "test"));
        let mut buf = [0u8; 1232];
        let packet = || crate::sniff::Captured {
            packet: Bytes::from_static(b"packet"),
            offset: 0,
            can_fragment: false,
        };
        assert!(input.try_send((source, dest, packet())).is_ok());
        let addr = tokio::select! {
            result=&mut job=>panic!("dispatcher stopped {result:?}"),
            result=app.recv_from(&mut buf)=>result.unwrap().1
        };
        if outbound {
            for seq in 0..2 * UDP_FLOW_QUEUE {
                let frame = crate::sniff::Captured {
                    packet: Bytes::from(vec![seq as u8; 160]),
                    offset: 0,
                    can_fragment: false,
                };
                assert!(input.try_send((source, dest, frame)).is_ok());
                tokio::select! {
                    result=&mut job=>panic!("dispatcher stopped {result:?}"),
                    result=app.recv_from(&mut buf)=>{
                        let(n,peer)=result.unwrap();
                        assert_eq!(peer,addr);
                        assert_eq!(&buf[..n],&[seq as u8;160]);
                    }
                }
            }
        } else {
            for seq in 0..2 * UDP_FLOW_QUEUE {
                let frame = [seq as u8; 1200];
                app.send_to(&frame, addr).await.unwrap();
                tokio::select! {
                    result=&mut job=>panic!("dispatcher stopped {result:?}"),
                    value=replies.recv()=>{
                        let(data,sender,to)=value.unwrap();
                        assert_eq!((sender,to),(dest,source));
                        assert_eq!(data.as_ref(),frame);
                    }
                }
            }
        }
        assert!(input.try_send((source, dest, packet())).is_ok());
        tokio::select! {
            result=&mut job=>panic!("dispatcher stopped {result:?}"),
            result=app.recv_from(&mut buf)=>{
                let (n,peer)=result.unwrap();
                assert_eq!(peer,addr);
                assert_eq!(&buf[..n],b"packet");
            }
        }
    };
    timeout(Duration::from_secs(5), run).await.unwrap();
    engine.shutdown().await;
}
