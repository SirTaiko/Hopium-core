use crate::config::OutboundKind;
use crate::{
    engine::{DEADLINE, Flow, Shared, UDP_IDLE},
    vless,
    wire::{Target, invalid},
};
use bytes::Bytes;
use std::{
    borrow::Cow,
    collections::HashMap,
    io,
    pin::{Pin, pin},
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
};
use tokio::{net::UdpSocket, sync::mpsc, task::JoinSet, time::timeout};

pub(crate) type Packet = (Target, Bytes);
type Reply<'a> = (Cow<'a, Target>, Bytes);

/// The inbound owns the reply queue and chooses how to handle a busy writer.
#[derive(Clone)]
pub(crate) enum Replies {
    Socks(mpsc::Sender<Packet>),
    // A plain VLESS stream or TUN flow already knows its reply address.
    #[cfg(any(test, feature = "tun", feature = "vless-inbound"))]
    Backpressure(mpsc::Sender<Bytes>),
    #[cfg(any(test, feature = "tun"))]
    DropWhenFull(mpsc::Sender<Bytes>),
    #[cfg(feature = "hysteria2-inbound")]
    Hysteria(mpsc::Sender<HyReply>, usize),
    #[cfg(feature = "vless-inbound")]
    Xudp(u16, mpsc::Sender<vless::xudp::Response>),
}

enum PendingReply<'a> {
    Socks(&'a mpsc::Sender<Packet>, Packet),
    #[cfg(any(test, feature = "tun", feature = "vless-inbound"))]
    Payload(&'a mpsc::Sender<Bytes>, Bytes),
    #[cfg(feature = "vless-inbound")]
    Xudp(
        &'a mpsc::Sender<vless::xudp::Response>,
        vless::xudp::Response,
    ),
}

impl PendingReply<'_> {
    async fn send(self) -> io::Result<()> {
        let sent = match self {
            Self::Socks(tx, packet) => tx.send(packet).await.is_ok(),
            #[cfg(any(test, feature = "tun", feature = "vless-inbound"))]
            Self::Payload(tx, data) => tx.send(data).await.is_ok(),
            #[cfg(feature = "vless-inbound")]
            Self::Xudp(tx, item) => tx.send(item).await.is_ok(),
        };
        if sent {
            Ok(())
        } else {
            Err(io::ErrorKind::BrokenPipe.into())
        }
    }
}

impl Replies {
    /// Only queues that multiplex destinations need to own a source address.
    /// Keep a full queue's item outside the channel until its slot is ready.
    fn offer<'a>(
        &'a self,
        drops: &AtomicU64,
        (source, data): Reply<'_>,
    ) -> Option<impl Future<Output = io::Result<()>> + use<'a>> {
        self.offer_with(drops, || source.into_owned(), data)
            .map(PendingReply::send)
    }

    fn offer_authority<'a>(
        &'a self,
        drops: &AtomicU64,
        address: &hyper::http::uri::Authority,
        data: Bytes,
    ) -> io::Result<Option<impl Future<Output = io::Result<()>> + use<'a>>> {
        let source = Target::checked_authority(address, None)?;
        Ok(self.offer_with(drops, source, data).map(PendingReply::send))
    }

    fn offer_with<'a>(
        &'a self,
        _drops: &AtomicU64,
        source: impl FnOnce() -> Target,
        data: Bytes,
    ) -> Option<PendingReply<'a>> {
        let pending = match self {
            Self::Socks(tx) => {
                PendingReply::Socks(tx, tx.try_send((source(), data)).err()?.into_inner())
            }
            #[cfg(any(test, feature = "tun", feature = "vless-inbound"))]
            Self::Backpressure(tx) => {
                PendingReply::Payload(tx, tx.try_send(data).err()?.into_inner())
            }
            #[cfg(any(test, feature = "tun"))]
            Self::DropWhenFull(tx) => {
                let len = data.len();
                UdpQueueDrops::enqueue(_drops, tx, data, len);
                return None;
            }
            #[cfg(feature = "hysteria2-inbound")]
            Self::Hysteria(tx, limit) => {
                let len = data.len();
                let reply = HyReply::Routed((source(), data));
                UdpQueueDrops::enqueue_flow(_drops, tx, reply, len, *limit);
                return None;
            }
            #[cfg(feature = "vless-inbound")]
            Self::Xudp(_, tx) => {
                let item = vless::xudp::Response::Routed((source(), data));
                PendingReply::Xudp(tx, tx.try_send(item).err()?.into_inner())
            }
        };
        Some(pending)
    }

    async fn deliver(&self, drops: &AtomicU64, packet: Reply<'_>) -> io::Result<()> {
        if let Some(wait) = self.offer(drops, packet) {
            wait.await?;
        }
        Ok(())
    }
}

// Keep the same reservation future across select! iterations. Unrelated
// uploads must not send a waiting destination to the back of the line.
async fn flush_reply<F: Future<Output = io::Result<()>>>(
    pending: Pin<&mut Option<F>>,
) -> io::Result<()> {
    pending.as_pin_mut().expect("pending reply").await
}

/// The relay owns the only sender. After it exits (including EOF), finish
/// writing complete frames. A writer failure or outer cancellation still
/// releases the relay immediately.
#[cfg(any(feature = "tun", feature = "vless-inbound"))]
pub(crate) async fn drain_replies(
    relay: impl Future<Output = io::Result<()>>,
    writer: impl Future<Output = io::Result<()>>,
) -> io::Result<()> {
    tokio::pin!(writer);
    tokio::select! {
        r = &mut writer => r,
        r = relay => {
            writer.await?;
            r
        }
    }
}

// A 16 Mbit/s sender can deliver ~195 packets of 160 bytes in one 15.6 ms
// scheduling interval. Only small payloads may use the extra slots.
pub(crate) const UDP_BURST_QUEUE: usize = 256;
pub(crate) const BURST_PAYLOAD: usize = 256;
pub(crate) const UDP_FLOW_QUEUE: usize = 16;
const UDP_LARGE_QUEUE: usize = 4;
const UDP_SMALL_PAYLOAD: usize = 2048;

#[derive(Default)]
pub(crate) struct UdpQueueDrops {
    pub input: AtomicU64,
    pub to_flow: AtomicU64,
    /// Packets for a new TUN pair while all existing pairs are live.
    pub tun_flow_limit: AtomicU64,
    pub to_client: AtomicU64,
    pub output: AtomicU64,
    destination: AtomicU64,
    response: AtomicU64,
}

impl UdpQueueDrops {
    fn count<T>(counter: &AtomicU64, error: mpsc::error::TrySendError<T>) {
        if matches!(error, mpsc::error::TrySendError::Full(_)) {
            counter.fetch_add(1, Ordering::Relaxed);
        }
    }

    pub fn reserve<'a, T>(
        counter: &AtomicU64,
        sender: &'a mpsc::Sender<T>,
        len: usize,
        limit: usize,
    ) -> Option<mpsc::Permit<'a, T>> {
        // Several destinations can send replies to the same association.
        // Include this producer's reservation in the occupancy check.
        match sender.try_reserve() {
            Ok(permit)
                if len <= BURST_PAYLOAD || sender.max_capacity() - sender.capacity() <= limit =>
            {
                Some(permit)
            }
            Ok(_) => {
                counter.fetch_add(1, Ordering::Relaxed);
                None
            }
            Err(error) => {
                Self::count(counter, error);
                None
            }
        }
    }

    #[cfg(any(test, feature = "tun"))]
    pub fn enqueue<T>(counter: &AtomicU64, sender: &mpsc::Sender<T>, packet: T, len: usize) {
        Self::enqueue_flow(counter, sender, packet, len, UDP_FLOW_QUEUE);
    }

    #[cfg(any(test, feature = "tun", feature = "hysteria2-inbound"))]
    pub fn enqueue_flow<T>(
        counter: &AtomicU64,
        sender: &mpsc::Sender<T>,
        packet: T,
        len: usize,
        normal: usize,
    ) {
        if let Some(permit) = Self::reserve_flow(counter, sender, len, normal) {
            permit.send(packet);
        }
    }

    fn reserve_flow<'a, T>(
        counter: &AtomicU64,
        sender: &'a mpsc::Sender<T>,
        len: usize,
        normal: usize,
    ) -> Option<mpsc::Permit<'a, T>> {
        let limit = if len > UDP_SMALL_PAYLOAD {
            UDP_LARGE_QUEUE
        } else {
            normal
        };
        Self::reserve(counter, sender, len, limit)
    }

    /// One scheduling opportunity per full burst. Never wait for capacity
    /// on a particular destination, which would stall unrelated TUN flows.
    #[cfg(any(test, feature = "tun", feature = "hysteria2-inbound"))]
    pub async fn yield_on_burst<T>(
        sender: &mpsc::Sender<T>,
        len: usize,
        limit: usize,
        stalled: &mut bool,
    ) {
        if len <= BURST_PAYLOAD || len > UDP_SMALL_PAYLOAD {
            return;
        }
        let full = || sender.max_capacity() - sender.capacity() >= limit;
        if !full() {
            *stalled = false;
        } else if !*stalled {
            tokio::task::yield_now().await;
            *stalled = full();
        }
    }

    pub fn report(&self) {
        tracing::debug!(
            input = self.input.load(Ordering::Relaxed),
            to_flow = self.to_flow.load(Ordering::Relaxed),
            tun_flow_limit = self.tun_flow_limit.load(Ordering::Relaxed),
            to_client = self.to_client.load(Ordering::Relaxed),
            output = self.output.load(Ordering::Relaxed),
            "TUN UDP queue drops"
        );
        tracing::debug!(
            destination = self.destination.load(Ordering::Relaxed),
            response = self.response.load(Ordering::Relaxed),
            "Proxy UDP queue drops"
        );
    }
}

/// Both halves share one deadline; checking it never cancels a partial TCP frame.
pub(crate) struct AssociationIdle(std::sync::Mutex<tokio::time::Instant>);

impl AssociationIdle {
    pub fn new() -> Self {
        Self(std::sync::Mutex::new(tokio::time::Instant::now()))
    }

    pub fn record_packet(&self) {
        *self.0.lock().unwrap() = tokio::time::Instant::now();
    }

    pub async fn expired(&self) {
        loop {
            let deadline = *self.0.lock().unwrap() + UDP_IDLE;
            if deadline <= tokio::time::Instant::now() {
                return;
            }
            tokio::time::sleep_until(deadline).await;
        }
    }
}

/// Dispatch straight from each inbound reader. A second queue drained by the
/// same task can fill before the dispatcher gets a chance to poll even once.
pub(crate) struct Destinations<'a> {
    shared: &'a Arc<Shared>,
    inbound: &'a str,
    peer: Option<crate::process::Peer>,
    responses: Replies,
    normal_limit: usize,
    flows: HashMap<Target, mpsc::Sender<Bytes>>,
    workers: JoinSet<()>,
}

impl<'a> Destinations<'a> {
    pub fn new(
        shared: &'a Arc<Shared>,
        inbound: &'a str,
        peer: Option<crate::process::Peer>,
        responses: Replies,
    ) -> Self {
        let normal_limit = match &responses {
            #[cfg(feature = "hysteria2-inbound")]
            Replies::Hysteria(_, limit) => *limit,
            _ => UDP_FLOW_QUEUE,
        };
        Self {
            shared,
            inbound,
            peer,
            responses,
            normal_limit,
            flows: HashMap::new(),
            workers: JoinSet::new(),
        }
    }

    #[cfg(feature = "hysteria2-inbound")]
    pub fn route(&mut self, dst: &Target, data: Bytes) {
        self.route_with(dst, data.len(), || data);
    }

    /// The frame is already admitted. Let its destination run before
    /// consuming another burst of decoded data from the same TCP stream.
    #[cfg(feature = "vless-inbound")]
    pub async fn route_xudp(&mut self, dst: &Target, data: Bytes) {
        if self.route_with(dst, data.len(), || data) {
            tokio::task::yield_now().await;
        }
    }

    /// The SOCKS reader lends us its buffer. Only copy an admitted datagram.
    /// The single producer can request a turn on a successful enqueue at
    /// half or full occupancy. Never wait for a particular destination.
    /// A stalled destination cannot cause a yield for each discarded packet.
    pub fn route_with(&mut self, dst: &Target, len: usize, data: impl FnOnce() -> Bytes) -> bool {
        let drops = &self.shared.udp_queue_drops.destination;
        if let Some(active) = self.flows.get(dst).filter(|sender| !sender.is_closed()) {
            if let Some(slot) = UdpQueueDrops::reserve_flow(drops, active, len, self.normal_limit) {
                let give_turn = if (BURST_PAYLOAD + 1..=UDP_SMALL_PAYLOAD).contains(&len) {
                    let used = active.max_capacity() - active.capacity();
                    used == self.normal_limit / 2 || used == self.normal_limit
                } else {
                    false
                };
                slot.send(data());
                return give_turn;
            }
            return false;
        }
        // Reap at admission, keeping the hot path independent of table size.
        while self.workers.try_join_next().is_some() {}
        if self.flows.len() >= 32 {
            self.flows.retain(|_, sender| !sender.is_closed());
            if self.flows.len() >= 32 {
                drops.fetch_add(1, Ordering::Relaxed);
                return false;
            }
        }
        let (send, recv) = mpsc::channel(UDP_BURST_QUEUE);
        let _ = send.try_send(data());
        let dst = dst.clone();
        self.flows.insert(dst.clone(), send);
        let responses = self.responses.clone();
        let owner = self.shared.clone();
        let tag = self.inbound.to_owned();
        let peer = self.peer;
        self.workers.spawn(async move {
            let mut packets = crate::sniff::UdpPackets::new(recv);
            let Ok(flow) = owner
                .flow_with(&tag, &dst, "udp", None, peer, &mut packets)
                .await
            else {
                return;
            };
            tokio::select! {
                _ = flow.cancel.cancelled() => {}
                _ = forward(&flow, &dst, packets, responses, None) => {}
            }
        });
        false
    }
}

/// The QUIC router already buffers an association. Dispatch each datagram
/// directly, without a second channel that the same task would have to drain.
#[cfg(feature = "hysteria2-inbound")]
pub(crate) async fn dispatch_hysteria(
    shared: &Arc<Shared>,
    inbound: &str,
    mut session: hopium_hysteria2::UdpSession,
) -> io::Result<()> {
    let normal_limit = session.normal_queue_limit();
    let mut last = crate::wire::DatagramTarget::default();
    let (back, mut replies) = mpsc::channel::<HyReply>(UDP_BURST_QUEUE);
    let mut destinations =
        Destinations::new(shared, inbound, None, Replies::Hysteria(back, normal_limit));
    loop {
        tokio::select! {
            _ = tokio::time::sleep(UDP_IDLE) => return Ok(()),
            packet = session.recv_authority() => {
                let (address, data) = packet?;
                destinations.route(last.hysteria(&address)?, data);
            }
            response = replies.recv() => {
                let Some(reply) = response else { return Ok(()) };
                reply.send(&session)?;
            }
        }
    }
}

#[cfg(feature = "hysteria2-inbound")]
pub(crate) enum HyReply {
    Direct(hyper::http::uri::Authority, bytes::BytesMut),
    Routed(Packet),
}

#[cfg(feature = "hysteria2-inbound")]
impl HyReply {
    // Includes brackets and the port for a full IPv6 socket address.
    const PREFIX: usize = 64;

    pub(crate) fn send(self, session: &hopium_hysteria2::UdpSession) -> io::Result<()> {
        match self {
            Self::Direct(address, data) => session.send_mut_frame_to(&address, data, Self::PREFIX),
            Self::Routed((source, data)) => {
                session.send_frame_to(&source.parsed_authority()?, data, 0)
            }
        }
    }
}

/// Read into a disjoint range, retaining room for a maximum-sized UDP
/// datagram. The next read may follow a cancelled one with a prefix in place.
#[cfg(any(feature = "hysteria2-inbound", feature = "vless-inbound"))]
pub(crate) async fn recv_prefixed(
    socket: &UdpSocket,
    buffer: &mut bytes::BytesMut,
    spare: Option<&mut bytes::BytesMut>,
    prefix: &[u8],
) -> io::Result<(bytes::BytesMut, usize)> {
    buffer.clear();
    let size = prefix.len() + usize::from(u16::MAX);
    if !buffer.try_reclaim(size) {
        // QUIC may still hold the last slice. A single previous allocation
        // is usually free by the time the current tail has been consumed.
        let reused = spare.is_some_and(|spare| {
            std::mem::swap(buffer, spare);
            buffer.clear();
            buffer.try_reclaim(size)
        });
        if !reused {
            *buffer = bytes::BytesMut::with_capacity(size + 8192);
        }
    }
    buffer.extend_from_slice(prefix);
    let len = socket.recv_buf(buffer).await?;
    Ok((buffer.split(), len))
}

const DATAGRAM_CAPACITY: usize = u16::MAX as usize;
const DIRECT_BUFFER: usize = DATAGRAM_CAPACITY + 8192;

async fn recv_direct(socket: &UdpSocket, buffer: &mut bytes::BytesMut) -> io::Result<Bytes> {
    // Loan short replies from the front while always retaining space for
    // the next maximum datagram, even if the receiver holds every loan.
    buffer.clear();
    let _ = buffer.try_reclaim(DIRECT_BUFFER);
    debug_assert!(buffer.capacity() >= DATAGRAM_CAPACITY);
    let len = socket.recv_buf(buffer).await?;
    if len == 0 {
        return Ok(Bytes::new());
    }
    if buffer.capacity() - len >= DATAGRAM_CAPACITY {
        return Ok(buffer.split().freeze());
    }
    // A queued burst must not pin another full receive allocation per packet.
    Ok(Bytes::copy_from_slice(buffer))
}

#[cfg(all(target_os = "linux", feature = "hysteria2-inbound"))]
fn gather_small(first: Bytes, packets: &mut crate::sniff::UdpPackets, out: &mut Vec<Bytes>) {
    use futures_util::FutureExt;
    debug_assert!(out.is_empty());
    let size = first.len();
    out.push(first);
    if size == 0 || size > BURST_PAYLOAD {
        return;
    }
    // Never wait for a packet to complete a burst. Preserve a different
    // length as the last, separate send and do not read past it.
    while out.len() < 8 {
        let Some(Some(next)) = packets.recv().now_or_never() else {
            break;
        };
        let same = next.len() == size;
        out.push(next);
        if !same {
            break;
        }
    }
}

#[cfg(all(target_os = "linux", feature = "hysteria2-inbound"))]
fn try_segment(socket: &UdpSocket, batch: &[Bytes], enabled: &mut bool) -> io::Result<usize> {
    use socket2::{MsgHdr, SockRef};
    use std::io::IoSlice;
    let size = batch[0].len();
    let count = batch.iter().take_while(|b| b.len() == size).count();
    if count < 2 || count > 8 || size == 0 || size > BURST_PAYLOAD {
        return Ok(0);
    }
    let slices: [IoSlice<'_>; 8] =
        std::array::from_fn(|i| IoSlice::new(batch.get(i).map_or(&[], Bytes::as_ref)));
    // One per-message UDP_SEGMENT control value. Leave socket options alone.
    #[repr(C, align(8))]
    struct Control([u8; 32]);
    let mut control = Control([0; 32]);
    // SAFETY: Linux cmsghdr and u16 fit this aligned, zeroed stack buffer.
    // The control slice and all payloads stay alive through the synchronous
    // sendmsg. Neither the pointer nor an IoSlice crosses an await point.
    let used = unsafe {
        let used = libc::CMSG_SPACE(2) as usize;
        assert!(used <= control.0.len() && std::mem::align_of::<libc::cmsghdr>() <= 8);
        let hdr = control.0.as_mut_ptr().cast::<libc::cmsghdr>();
        (*hdr).cmsg_len = libc::CMSG_LEN(2) as _;
        (*hdr).cmsg_level = libc::IPPROTO_UDP;
        (*hdr).cmsg_type = libc::UDP_SEGMENT;
        libc::CMSG_DATA(hdr)
            .cast::<u16>()
            .write_unaligned(size as u16);
        used
    };
    let msg = MsgHdr::new()
        .with_buffers(&slices[..count])
        .with_control(&control.0[..used]);
    let sent = socket.try_io(tokio::io::Interest::WRITABLE, || {
        SockRef::from(socket).sendmsg(&msg, libc::MSG_DONTWAIT)
    });
    segment_result(sent, size, count, enabled)
}

#[cfg(all(target_os = "linux", feature = "hysteria2-inbound"))]
fn segment_result(
    sent: io::Result<usize>,
    size: usize,
    count: usize,
    enabled: &mut bool,
) -> io::Result<usize> {
    match sent {
        Ok(n) if n == size * count => Ok(count),
        Ok(_) => Err(io::ErrorKind::WriteZero.into()),
        Err(e) if e.kind() == io::ErrorKind::WouldBlock => Ok(0),
        Err(e) if matches!(e.raw_os_error(), Some(libc::ENOPROTOOPT | libc::EOPNOTSUPP)) => {
            // This connected socket rejected UDP_SEGMENT. A replacement socket
            // starts fresh. Size, route and readiness errors remain retryable.
            *enabled = false;
            Ok(0)
        }
        Err(e)
            if matches!(
                e.raw_os_error(),
                Some(libc::EINVAL | libc::EMSGSIZE | libc::EIO)
            ) =>
        {
            Ok(0)
        }
        Err(e) => Err(e),
    }
}

#[cfg(all(target_os = "linux", feature = "hysteria2-inbound"))]
async fn send_small(
    socket: &UdpSocket,
    batch: &[Bytes],
    enabled: &mut bool,
    mut sent: impl FnMut(&Bytes),
) -> io::Result<usize> {
    let n = if *enabled && batch.len() >= 2 {
        try_segment(socket, batch, enabled)?
    } else {
        0
    };
    for data in &batch[..n] {
        sent(data);
    }
    for data in &batch[n..] {
        socket.send(data).await?;
        sent(data);
    }
    Ok(n)
}

pub(crate) async fn forward(
    flow: &Flow,
    dst: &Target,
    mut recv: crate::sniff::UdpPackets,
    replies: Replies,
    ptb: Option<mpsc::Sender<(Vec<u8>, usize)>>,
) -> io::Result<()> {
    let drops = &flow.shared.udp_queue_drops;
    let counter = if ptb.is_some() {
        &drops.to_client
    } else {
        &drops.response
    };
    let Some(out) = flow.out() else {
        while let Some(q) = timeout(UDP_IDLE, recv.recv()).await? {
            if let Ok(response) = flow.shared.context().dns_reply(&q, true).await {
                timeout(
                    UDP_IDLE,
                    replies.deliver(counter, (Cow::Borrowed(dst), response.into())),
                )
                .await??;
            }
        }
        return Ok(());
    };
    let concrete;
    let dst = if out.kind != OutboundKind::Direct
        && let Some(ip) = flow.addresses.first()
    {
        concrete = Target::from_socket(std::net::SocketAddr::new(*ip, flow.target.port))?;
        &concrete
    } else {
        &flow.target
    };
    match out.kind {
        OutboundKind::Direct => {
            let socket = timeout(DEADLINE, async {
                let addresses = flow.direct_ips(out).await?;
                let mut last = invalid("no reachable UDP destination address");
                for &ip in addresses.iter() {
                    let peer = std::net::SocketAddr::new(ip, dst.port);
                    let socket = match flow.snapshot.egress.udp(peer).and_then(UdpSocket::from_std)
                    {
                        Ok(s) => s,
                        Err(e) => {
                            last = e;
                            continue;
                        }
                    };
                    match socket.connect(peer).await {
                        Ok(()) => return Ok(socket),
                        Err(e) => last = e,
                    }
                }
                Err(last)
            })
            .await??;
            let source = socket.peer_addr()?;
            #[cfg(feature = "hysteria2-inbound")]
            if let Replies::Hysteria(tx, limit) = &replies {
                // Leave the system default on ordinary client and non-Hysteria
                // sockets. Only a busy server relay can receive whole UDP bursts.
                #[cfg(target_os = "linux")]
                if *limit > UDP_FLOW_QUEUE {
                    const BUFFER: usize = 256 * 1024;
                    let sock = socket2::SockRef::from(&socket);
                    if sock.recv_buffer_size().is_ok_and(|bytes| bytes < BUFFER) {
                        let _ = sock.set_recv_buffer_size(BUFFER);
                    }
                }
                let address = Target::from_socket(source)?.parsed_authority()?;
                let mut buffer = bytes::BytesMut::new();
                let mut spare = bytes::BytesMut::new();
                #[cfg(target_os = "linux")]
                let mut burst = Vec::new();
                #[cfg(target_os = "linux")]
                // Keep draining ready groups after falling back to individual
                // sends. Only the segment capability belongs to this socket.
                let mut segment = true;
                let mut stalled = false;
                loop {
                    tokio::select! {
                        _ = tokio::time::sleep(UDP_IDLE) => return Ok(()),
                        dat = recv.recv() => {
                            let Some(data) = dat else { return Ok(()) };
                            #[cfg(target_os = "linux")]
                            if *limit > UDP_FLOW_QUEUE && !data.is_empty() && data.len() <= BURST_PAYLOAD {
                                gather_small(data, &mut recv, &mut burst);
                                send_small(&socket, &burst, &mut segment, |packet| {
                                    flow.sent(packet.len());
                                }).await?;
                                burst.clear();
                                continue;
                            }
                            socket.send(&data).await?;
                            flow.sent(data.len());
                        }
                        packet = recv_prefixed(&socket, &mut buffer, Some(&mut spare), &[0; HyReply::PREFIX]) => {
                            let (frame, len) = packet?;
                            flow.received(len);
                            UdpQueueDrops::yield_on_burst(tx, len, *limit, &mut stalled).await;
                            UdpQueueDrops::enqueue_flow(counter, tx, HyReply::Direct(address.clone(), frame), len, *limit);
                        }
                    }
                }
            }
            #[cfg(feature = "vless-inbound")]
            if let Replies::Xudp(session_id, tx) = &replies {
                let mut frames = vless::xudp::Direct::new(*session_id, source)?;
                let idle = AssociationIdle::new();
                let upload = async {
                    while let Some(data) = recv.recv().await {
                        socket.send(&data).await?;
                        flow.sent(data.len());
                        idle.record_packet();
                    }
                    Ok(())
                };
                let download = async {
                    loop {
                        let (frame, size) = frames.receive(&socket).await?;
                        flow.received(size);
                        idle.record_packet();
                        tx.send(vless::xudp::Response::Frame(frame))
                            .await
                            .map_err(|_| io::ErrorKind::BrokenPipe)?;
                    }
                };
                return tokio::select! {
                    r = upload => r,
                    r = download => r,
                    _ = idle.expired() => Ok(()),
                };
            }
            #[cfg(feature = "tun")]
            let v6 = source.is_ipv6();
            #[cfg(feature = "tun")]
            let mut fragmentation = None;
            let source = Target::from_socket(source)?;
            let mut buffer = bytes::BytesMut::with_capacity(DIRECT_BUFFER);
            let mut pending = pin!(None);
            loop {
                tokio::select! {
                    _=tokio::time::sleep(UDP_IDLE)=>break,
                    dat=recv.recv_record()=>{
                        let Some(packet) = dat else { break };
                        #[cfg(feature = "tun")]
                        if packet.offset != 0 && fragmentation != Some(packet.can_fragment) {
                            crate::tun::direct_mtu::fragmentation(&socket, v6, packet.can_fragment)?;
                            fragmentation = Some(packet.can_fragment);
                        }
                        let payload = packet.payload();
                        let sent = socket.send(payload).await;
                        #[cfg(feature = "tun")]
                        if let Err(error) = &sent && let Some(report) = ptb.as_ref()
                            && crate::tun::direct_mtu::too_large(error)
                        {
                            if let Some(quote) = packet.quote()
                                && let Some(mtu) = crate::tun::direct_mtu::inner_limit(&socket, v6, quote, payload.len())
                            {
                                let _ = report.try_send((quote.to_vec(), mtu));
                            }
                            continue;
                        }
                        sent?;
                        flow.sent(payload.len());
                    }
                    done=flush_reply(pending.as_mut()), if pending.is_some()=>{
                        done?;
                        pending.set(None);
                    }
                    packet=recv_direct(&socket, &mut buffer), if pending.is_none()=>{
                        // A delayed error is not proof about a particular request.
                        #[cfg(feature = "tun")]
                        if ptb.is_some() && packet.as_ref().is_err_and(crate::tun::direct_mtu::too_large){continue;}
                        let packet = packet?;
                        flow.received(packet.len());
                        pending.set(replies.offer(counter, (Cow::Borrowed(&source), packet)));
                    }
                }
            }
        }
        OutboundKind::Hysteria2 => {
            let until = tokio::time::Instant::now() + DEADLINE;
            let mut session =
                tokio::time::timeout_at(until, flow.snapshot.hy_udp(&flow.context, out, until))
                    .await??;
            let destination = dst.parsed_authority()?;
            let mut pending = pin!(None);
            #[cfg(feature = "tun")]
            let mut stalled = false;
            loop {
                tokio::select! {
                    _=tokio::time::sleep(UDP_IDLE)=>break,
                    dat=recv.recv_frame()=>{
                    let Some((frame, offset))=dat else{break};
                    let size=frame.len()-offset;
                    session.send_frame_to(&destination,frame,offset)?;
                    flow.sent(size);
                }
                    done=flush_reply(pending.as_mut()), if pending.is_some()=>{
                        done?;
                        pending.set(None);
                    }
                    packet=session.recv_authority(), if pending.is_none()=>{
                        let (src,d)=packet?;flow.received(d.len());
                        #[cfg(feature = "tun")]
                        if let Replies::DropWhenFull(tx) = &replies {
                            UdpQueueDrops::yield_on_burst(tx, d.len(), UDP_FLOW_QUEUE, &mut stalled).await;
                        }
                        pending.set(replies.offer_authority(counter, &src, d)?);
                    }
                }
            }
        }
        OutboundKind::Vless => {
            let stream = timeout(
                DEADLINE,
                out.dial_vless(&flow.context, dst, vless::Command::Udp),
            )
            .await??;
            let xudp = out.vision();
            let (mut r, mut w) = tokio::io::split(stream);
            let idle = AssociationIdle::new();
            let upload = async {
                let mut first = true;
                let mut encoder = vless::xudp::Encoder::default();
                while let Some(d) = recv.recv().await {
                    idle.record_packet();
                    if xudp {
                        #[cfg(feature = "tun")]
                        if !first && ptb.is_some() {
                            let (_, bytes) = encoder
                                .write_tun(&mut w, &dst.host, dst.port, &d, &mut recv)
                                .await?;
                            flow.sent(bytes);

                            continue;
                        }

                        encoder
                            .write(&mut w, 0, &dst.host, dst.port, first, &d)
                            .await?;
                        first = false;
                    } else {
                        vless::write_packet(&mut w, &d).await?;
                    }
                    flow.sent(d.len());
                }
                Ok(())
            };
            let download = async {
                loop {
                    let (source, bytes) = if xudp {
                        vless::reality::read_xudp_from(&mut r).await?
                    } else {
                        (None, vless::read_packet(&mut r).await?)
                    };
                    idle.record_packet();
                    let source = match source {
                        Some((host, port)) => Cow::Owned(Target::new(host, port)?),
                        None => Cow::Borrowed(dst),
                    };
                    flow.received(bytes.len());
                    replies.deliver(counter, (source, bytes.into())).await?;
                }
            };
            tokio::select! {r=upload=>return r,r=download=>return r,_=idle.expired()=>return Ok(())}
        }
        _ => return Err(invalid("unsupported UDP outbound")),
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    fn response(seq: u8) -> Reply<'static> {
        (
            Cow::Owned(Target::new("192.0.2.1", 53).unwrap()),
            Bytes::from(vec![seq; 160]),
        )
    }

    #[cfg(feature = "hysteria2-inbound")]
    #[tokio::test]
    async fn prefixed_replies_reuse_released_ranges_and_retain_live_ones() -> io::Result<()> {
        let local = UdpSocket::bind("127.0.0.1:0").await?;
        let peer = UdpSocket::bind("127.0.0.1:0").await?;
        peer.connect(local.local_addr()?).await?;
        local.connect(peer.local_addr()?).await?;
        let mut buf = bytes::BytesMut::new();
        let mut spare = bytes::BytesMut::new();
        let prefix = [0x55; HyReply::PREFIX];
        let mut held = Vec::new();
        let mut first = std::ptr::null();
        for (i, n) in [9000, 9000, 160, 0, 65507].into_iter().enumerate() {
            if i == 2 {
                let (packet, _) = held.remove(0);
                drop(packet);
            }
            // Abandon one pending read, including its partially prepared prefix.
            assert!(
                futures_util::poll!(pin!(recv_prefixed(
                    &local,
                    &mut buf,
                    Some(&mut spare),
                    &prefix
                )))
                .is_pending()
            );
            let data = vec![i as u8; n];
            peer.send(&data).await?;
            let (frame, len) = timeout(
                Duration::from_secs(2),
                recv_prefixed(&local, &mut buf, Some(&mut spare), &prefix),
            )
            .await??;
            assert_eq!(len, n);
            assert_eq!(&frame[..prefix.len()], &prefix);
            if i == 0 {
                first = frame.as_ptr();
            } else if i == 2 {
                assert_eq!(first, frame.as_ptr());
            }
            held.push((frame, data));
        }
        for (frame, data) in held {
            assert_eq!(&frame[prefix.len()..], data);
        }
        Ok(())
    }

    #[test]
    fn payload_replies_validate_before_skipping_the_source_allocation() {
        let drops = AtomicU64::default();
        for reliable in [true, false] {
            let (tx, mut rx) = mpsc::channel(1);
            let replies = if reliable {
                Replies::Backpressure(tx)
            } else {
                Replies::DropWhenFull(tx)
            };
            for invalid in [
                "host",
                "host:0",
                "host:65536",
                "bad..name:53",
                "user@host:53",
            ] {
                let address = invalid.parse().unwrap();
                assert!(
                    replies
                        .offer_authority(&drops, &address, Bytes::new())
                        .is_err()
                );
                assert!(rx.try_recv().is_err());
            }
            assert!(
                replies
                    .offer_with(&drops, || panic!("unused source"), Bytes::from_static(b"v"))
                    .is_none()
            );
            assert_eq!(rx.try_recv().unwrap(), b"v"[..]);
        }

        let (tx, mut rx) = mpsc::channel(1);
        let replies = Replies::Socks(tx);
        for address in ["example.org:53", "192.0.2.1:53", "[2001:db8::1]:53"] {
            let address = address.parse().unwrap();
            assert!(
                replies
                    .offer_authority(&drops, &address, Bytes::from_static(b"v"))
                    .unwrap()
                    .is_none()
            );
            let (source, bytes) = rx.try_recv().unwrap();
            assert_eq!(source, Target::from_authority(&address).unwrap());
            assert_eq!(bytes, b"v"[..]);
        }
        assert_eq!(drops.load(Ordering::Relaxed), 0);
    }

    #[tokio::test]
    async fn waiting_replies_keep_their_turn_and_resume_without_duplication() {
        let drops = AtomicU64::default();
        let (tx, mut rx) = mpsc::channel(4);
        let replies = Replies::Backpressure(tx);
        for i in 0..4 {
            assert!(replies.offer(&drops, response(i)).is_none());
        }
        let mut first = pin!(replies.offer(&drops, response(4)));
        let mut second = pin!(replies.offer(&drops, response(5)));
        for _ in 0..3 {
            assert!(futures_util::poll!(pin!(flush_reply(first.as_mut()))).is_pending());
            assert!(futures_util::poll!(pin!(flush_reply(second.as_mut()))).is_pending());
        }
        assert_eq!(rx.recv().await.unwrap(), response(0).1);
        assert!(futures_util::poll!(pin!(flush_reply(second.as_mut()))).is_pending());
        flush_reply(first.as_mut()).await.unwrap();
        assert_eq!(rx.recv().await.unwrap(), response(1).1);
        flush_reply(second.as_mut()).await.unwrap();
        for i in 2..6 {
            assert_eq!(rx.try_recv().unwrap(), response(i).1);
        }
        assert!(rx.try_recv().is_err());
        assert_eq!(drops.load(Ordering::Relaxed), 0);
    }

    #[tokio::test]
    async fn cancellation_releases_a_waiting_slot_and_a_closed_receiver_ends_delivery() {
        let drops = AtomicU64::default();
        let (tx, mut rx) = mpsc::channel(1);
        let replies = Replies::Backpressure(tx);
        replies.deliver(&drops, response(1)).await.unwrap();
        {
            let mut pending = pin!(replies.offer(&drops, response(2)));
            assert!(futures_util::poll!(pin!(flush_reply(pending.as_mut()))).is_pending());
            rx.recv().await.unwrap();
        }
        assert!(replies.offer(&drops, response(3)).is_none());
        let mut last = pin!(replies.offer(&drops, response(4)));
        assert!(futures_util::poll!(pin!(flush_reply(last.as_mut()))).is_pending());
        drop(rx);
        assert_eq!(
            flush_reply(last.as_mut()).await.unwrap_err().kind(),
            io::ErrorKind::BrokenPipe
        );
        assert_eq!(drops.load(Ordering::Relaxed), 0);
    }

    #[tokio::test]
    async fn datagram_paths_keep_their_existing_drop_policy() {
        let drops = AtomicU64::default();
        let (tx, mut rx) = mpsc::channel(1);
        let replies = Replies::DropWhenFull(tx);
        assert!(replies.offer(&drops, response(1)).is_none());
        assert!(replies.offer(&drops, response(2)).is_none());
        assert_eq!(rx.try_recv().unwrap(), response(1).1);
        assert_eq!(drops.load(Ordering::Relaxed), 1);
    }

    #[test]
    fn small_bursts_leave_large_replies_bounded() {
        let (sender, receiver) = mpsc::channel(UDP_BURST_QUEUE);
        let drops = AtomicU64::default();
        for _ in 0..4 {
            UdpQueueDrops::enqueue(&drops, &sender, (), 65507);
        }
        UdpQueueDrops::enqueue(&drops, &sender, (), 2049);
        assert_eq!(receiver.len(), 4);
        for _ in 4..UDP_FLOW_QUEUE {
            UdpQueueDrops::enqueue(&drops, &sender, (), 2048);
        }
        assert_eq!(receiver.len(), UDP_FLOW_QUEUE);
        UdpQueueDrops::enqueue(&drops, &sender, (), BURST_PAYLOAD + 1);
        assert_eq!(receiver.len(), UDP_FLOW_QUEUE);
        for _ in UDP_FLOW_QUEUE..UDP_BURST_QUEUE {
            UdpQueueDrops::enqueue(&drops, &sender, (), BURST_PAYLOAD);
        }
        assert_eq!(receiver.len(), UDP_BURST_QUEUE);
        UdpQueueDrops::enqueue(&drops, &sender, (), 1);
        drop(receiver);
        UdpQueueDrops::enqueue(&drops, &sender, (), 3000);
        assert_eq!(drops.load(Ordering::Relaxed), 3);
    }

    #[tokio::test]
    async fn cached_address_does_not_reuse_a_closed_flow() {
        let engine = crate::Engine::start(crate::Config::builder().build().unwrap())
            .await
            .unwrap();
        let (reply, _out) = mpsc::channel(4);
        let mut router = Destinations::new(&engine.shared, "test", None, Replies::Socks(reply));
        let mut last = crate::wire::DatagramTarget::default();
        let encoded = [1, 127, 0, 0, 1, 0, 53];
        let dst = last.socks(&mut &encoded[..]).await.unwrap();
        let (old, receiver) = mpsc::channel(UDP_BURST_QUEUE);
        router.flows.insert(dst.clone(), old.clone());
        drop(receiver);
        let dst = last.socks(&mut &encoded[..]).await.unwrap();
        router.route_with(dst, 1, || Bytes::from_static(b"x"));
        assert!(!old.same_channel(&router.flows[dst]));
        assert_eq!(router.flows.len(), 1);
        // No network access is required by this admission test.
        router.workers.abort_all();
        while router.workers.join_next().await.is_some() {}
        drop(router);
        engine.shutdown().await;
    }

    #[cfg(feature = "vless-inbound")]
    #[tokio::test]
    async fn a_ready_destination_gets_its_burst_before_another_frame_is_decoded() {
        let engine = crate::Engine::start(crate::Config::builder().build().unwrap())
            .await
            .unwrap();
        let dst = Target::new("192.0.2.1", 53).unwrap();
        let (reply, _out) = mpsc::channel(4);
        let mut router = Destinations::new(&engine.shared, "test", None, Replies::Xudp(0, reply));
        let (flow, mut reader) = mpsc::channel(UDP_BURST_QUEUE);
        router.flows.insert(dst.clone(), flow);
        // Model already decoded frames and a destination task on the same
        // executor. Nothing is waiting for network I/O in this burst.
        let total = 2 * UDP_FLOW_QUEUE;
        let send = async move {
            for i in 0..total {
                router
                    .route_xudp(&dst, Bytes::from(vec![i as u8; 1200]))
                    .await;
            }
            drop(router);
        };
        let collect = async move {
            let mut seen = Vec::new();
            while let Some(p) = reader.recv().await {
                assert_eq!(p.len(), 1200);
                seen.push(p[0] as usize);
            }
            seen
        };
        let (_, seen) = timeout(Duration::from_secs(2), async {
            tokio::join!(send, collect)
        })
        .await
        .unwrap();
        let dropped = engine
            .shared
            .udp_queue_drops
            .destination
            .load(Ordering::Relaxed);
        engine.shutdown().await;
        assert_eq!(dropped, 0, "lost messages despite a ready destination");
        assert_eq!(seen, (0..total).collect::<Vec<_>>());
    }

    #[cfg(feature = "vless-inbound")]
    #[tokio::test]
    async fn a_stalled_destination_cannot_block_a_different_address() {
        let engine = crate::Engine::start(crate::Config::builder().build().unwrap())
            .await
            .unwrap();
        let busy = Target::new("192.0.2.1", 53).unwrap();
        let other = Target::new("192.0.2.2", 53).unwrap();
        let (reply, _out) = mpsc::channel(4);
        let mut router = Destinations::new(&engine.shared, "test", None, Replies::Xudp(0, reply));
        let (flow, mut reader) = mpsc::channel(UDP_BURST_QUEUE);
        let (sink, mut secondary) = mpsc::channel(UDP_BURST_QUEUE);
        for i in 0..UDP_FLOW_QUEUE {
            flow.try_send(Bytes::from(vec![i as u8; 1200])).unwrap();
        }
        router.flows.insert(busy.clone(), flow);
        router.flows.insert(other.clone(), sink);
        let packet = Bytes::from(vec![7; 1200]);
        for _ in 0..2 {
            assert!(futures_util::poll!(pin!(router.route_xudp(&busy, packet.clone()))).is_ready());
        }
        assert!(futures_util::poll!(pin!(router.route_xudp(&other, packet.clone()))).is_ready());
        assert_eq!(secondary.try_recv().unwrap(), packet);
        assert_eq!(
            engine
                .shared
                .udp_queue_drops
                .destination
                .load(Ordering::Relaxed),
            2
        );
        // Cancelling the fair turn cannot discard or send the admitted item twice.
        for _ in 0..UDP_FLOW_QUEUE / 2 + 1 {
            reader.try_recv().unwrap();
        }
        {
            let mut give = pin!(router.route_xudp(&busy, Bytes::from(vec![0xff; 1200])));
            assert!(futures_util::poll!(&mut give).is_pending());
        }
        assert_eq!(reader.len(), UDP_FLOW_QUEUE / 2);
        for _ in 1..UDP_FLOW_QUEUE / 2 {
            reader.try_recv().unwrap();
        }
        assert_eq!(reader.try_recv().unwrap(), Bytes::from(vec![0xff; 1200]));
        assert!(reader.try_recv().is_err());
        drop(router);
        engine.shutdown().await;
    }

    #[tokio::test]
    async fn tun_burst_gives_a_ready_consumer_one_turn_without_waiting_for_it() {
        let (tx, mut rx) = mpsc::channel(UDP_BURST_QUEUE);
        let mut stalled = false;
        for i in 0..UDP_FLOW_QUEUE {
            tx.try_send(i).unwrap();
        }
        let give_turn = async |size, stalled: &mut bool| {
            UdpQueueDrops::yield_on_burst(&tx, size, UDP_FLOW_QUEUE, stalled).await;
        };
        for size in [BURST_PAYLOAD, UDP_SMALL_PAYLOAD + 1] {
            assert!(futures_util::poll!(pin!(give_turn(size, &mut stalled))).is_ready());
        }
        {
            let mut first = pin!(give_turn(1152, &mut stalled));
            assert!(futures_util::poll!(&mut first).is_pending());
            first.await;
        }
        assert!(stalled);
        assert!(futures_util::poll!(pin!(give_turn(1152, &mut stalled))).is_ready());
        assert_eq!(rx.try_recv().unwrap(), 0);
        give_turn(1152, &mut stalled).await;
        assert!(!stalled);
        tx.try_send(UDP_FLOW_QUEUE).unwrap();
        {
            let mut next = pin!(give_turn(1152, &mut stalled));
            assert!(futures_util::poll!(&mut next).is_pending());
            assert_eq!(rx.try_recv().unwrap(), 1);
            next.await;
        }
        assert!(!stalled);
    }

    #[test]
    fn simultaneous_reservations_cannot_exceed_the_regular_limit() {
        let (tx, mut rx) = mpsc::channel(UDP_BURST_QUEUE);
        let drops = AtomicU64::default();
        let pending: Vec<_> = (0..32)
            .map(|_| UdpQueueDrops::reserve(&drops, &tx, 1024, 32).unwrap())
            .collect();
        assert!(UdpQueueDrops::reserve(&drops, &tx, 1024, 32).is_none());
        drop(pending);
        for id in 0..200 {
            UdpQueueDrops::enqueue_flow(&drops, &tx, id, 160, 32);
        }
        for id in 0..200 {
            assert_eq!(rx.try_recv().unwrap(), id);
        }
        UdpQueueDrops::enqueue(&drops, &tx, 200, 4096);
        assert_eq!(rx.try_recv().unwrap(), 200);
        assert_eq!(drops.load(Ordering::Relaxed), 1);
    }

    #[tokio::test]
    async fn direct_udp_loans_disjoint_ranges_and_bounds_a_stalled_queue() -> io::Result<()> {
        let local = UdpSocket::bind("127.0.0.1:0").await?;
        let peer = UdpSocket::bind("127.0.0.1:0").await?;
        local.connect(peer.local_addr()?).await?;
        peer.connect(local.local_addr()?).await?;
        let mut buffer = bytes::BytesMut::with_capacity(DIRECT_BUFFER);
        let start = buffer.as_ptr();
        let mut queued = Vec::new();
        for (i, len) in [160, 1152, 0, 2048, 4832, 1, 65507].into_iter().enumerate() {
            assert!(futures_util::poll!(pin!(recv_direct(&local, &mut buffer))).is_pending());
            let next = buffer.as_ptr();
            let data = vec![i as u8; len];
            peer.send(&data).await?;
            let reply = timeout(Duration::from_secs(2), recv_direct(&local, &mut buffer)).await??;
            if len > 0 {
                assert_eq!(reply.as_ptr() == next, i <= 4);
            }
            assert!(buffer.capacity() >= DATAGRAM_CAPACITY);
            queued.push((reply, data));
        }
        for (reply, original) in queued {
            assert_eq!(reply, original);
        }
        peer.send(b"again").await?;
        let reply = timeout(Duration::from_secs(2), recv_direct(&local, &mut buffer)).await??;
        assert_eq!(reply.as_ptr(), start);
        assert_eq!(reply, &b"again"[..]);
        Ok(())
    }

    #[tokio::test]
    async fn direct_udp_reuse_preserves_queued_packets_and_lengths() -> io::Result<()> {
        let first = UdpSocket::bind("127.0.0.1:0").await?;
        let second = UdpSocket::bind("127.0.0.1:0").await?;
        first.connect(second.local_addr()?).await?;
        second.connect(first.local_addr()?).await?;

        let mut buffer = bytes::BytesMut::with_capacity(DIRECT_BUFFER);
        let large = vec![0xa5; 65_507];
        first.send(&large).await?;
        let queued = timeout(Duration::from_secs(2), recv_direct(&second, &mut buffer)).await??;
        for data in [b"next".as_slice(), b""] {
            second.send(data).await?;
            let received =
                timeout(Duration::from_secs(2), recv_direct(&first, &mut buffer)).await??;
            assert_eq!(received, data);
        }
        assert_eq!(queued, large);
        Ok(())
    }

    #[tokio::test(start_paused = true)]
    async fn activity_postpones_the_existing_timer_then_real_inactivity_expires() {
        let idle = AssociationIdle::new();
        let expiry = idle.expired();
        tokio::pin!(expiry);
        let half = UDP_IDLE / 2;
        for _ in 0..3 {
            assert!(timeout(half, &mut expiry).await.is_err());
            idle.record_packet();
        }
        let start = tokio::time::Instant::now();
        timeout(UDP_IDLE + Duration::from_secs(1), expiry)
            .await
            .unwrap();
        assert_eq!(start.elapsed(), UDP_IDLE);
    }
}

#[cfg(all(test, target_os = "linux", feature = "hysteria2-inbound"))]
#[tokio::test]
async fn small_connected_bursts_preserve_boundaries_and_tail() -> io::Result<()> {
    for ip in ["127.0.0.1:0", "[::1]:0"] {
        let tx = UdpSocket::bind(ip).await?;
        let rx = UdpSocket::bind(ip).await?;
        tx.connect(rx.local_addr()?).await?;
        for size in [0, 1, 160, 256, 257] {
            for allow in [true, false] {
                let mut enabled = allow;
                let (send, incoming) = mpsc::channel(16);
                let mut packets = crate::sniff::UdpPackets::new(incoming);
                let mut pending = Vec::new();
                let mut expected = Vec::new();
                for i in 0..11 {
                    let dat = Bytes::from(vec![i; if i == 9 { 3 } else { size }]);
                    send.send(dat.clone()).await.unwrap();
                    expected.push(dat);
                }
                drop(send);
                let mut actual = Vec::new();
                while let Some(first) = packets.recv().await {
                    gather_small(first, &mut packets, &mut pending);
                    assert!(!pending.is_empty() && pending.len() <= 8);
                    let n = send_small(&tx, &pending, &mut enabled, |_| {}).await?;
                    if !allow || size == 0 || size > BURST_PAYLOAD {
                        assert_eq!(n, 0);
                    }
                    for _ in pending.drain(..) {
                        let mut buf = vec![0; 512];
                        let n =
                            timeout(std::time::Duration::from_secs(1), rx.recv(&mut buf)).await??;
                        buf.truncate(n);
                        actual.push(Bytes::from(buf));
                    }
                }
                assert_eq!(expected, actual);
            }
        }
        // One ready packet cannot wait for an unrelated future send.
        let (_send, incoming) = mpsc::channel(1);
        let mut packets = crate::sniff::UdpPackets::new(incoming);
        let mut ready = Vec::new();
        gather_small(Bytes::from_static(b"single"), &mut packets, &mut ready);
        assert_eq!(ready, [Bytes::from_static(b"single")]);
    }
    Ok(())
}

#[cfg(all(test, target_os = "linux", feature = "hysteria2-inbound"))]
#[test]
fn segment_support_is_socket_local_and_only_caches_unsupported_errors() -> io::Result<()> {
    for code in [
        libc::ENOPROTOOPT,
        libc::EOPNOTSUPP,
        libc::EAGAIN,
        libc::EMSGSIZE,
        libc::EINVAL,
        libc::EIO,
    ] {
        let mut enabled = true;
        assert_eq!(
            segment_result(
                Err(io::Error::from_raw_os_error(code)),
                160,
                3,
                &mut enabled
            )?,
            0
        );
        assert_eq!(
            enabled,
            !matches!(code, libc::ENOPROTOOPT | libc::EOPNOTSUPP)
        );
        let mut next = true;
        assert_eq!(segment_result(Ok(480), 160, 3, &mut next)?, 3);
        assert!(next);
    }
    let mut enabled = true;
    assert_eq!(
        segment_result(Ok(160), 160, 3, &mut enabled)
            .unwrap_err()
            .kind(),
        io::ErrorKind::WriteZero
    );
    assert_eq!(
        segment_result(
            Err(io::Error::from_raw_os_error(libc::ECONNREFUSED)),
            160,
            3,
            &mut enabled
        )
        .unwrap_err()
        .raw_os_error(),
        Some(libc::ECONNREFUSED)
    );
    assert!(enabled);
    Ok(())
}
