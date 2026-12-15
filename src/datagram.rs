use crate::{
    engine::{DEADLINE, Flow, Shared, UDP_IDLE},
    vless,
    wire::{Target, invalid},
};
use bytes::Bytes;
use std::{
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

/// The inbound owns the reply queue and chooses how to handle a busy writer.
#[derive(Clone)]
pub(crate) enum Replies {
    Backpressure(mpsc::Sender<Packet>),
    #[cfg(any(test, feature = "tun", feature = "vless-inbound"))]
    DropWhenFull(mpsc::Sender<Packet>),
    #[cfg(feature = "hysteria2-inbound")]
    Hysteria(mpsc::Sender<HyReply>, usize),
    #[cfg(feature = "vless-inbound")]
    Xudp(u16, mpsc::Sender<vless::xudp::Response>),
}

fn send_or_wait<T>(
    tx: &mpsc::Sender<T>,
    item: T,
) -> Option<impl Future<Output = io::Result<()>> + '_> {
    let item = tx.try_send(item).err()?.into_inner();
    Some(async move {
        tx.send(item)
            .await
            .map_err(|_| io::ErrorKind::BrokenPipe.into())
    })
}

impl Replies {
    /// Fast path for a free slot. Only a full queue with backpressure retains
    /// a packet, and only the task for that destination stops reading.
    fn offer(
        &self,
        _drops: &AtomicU64,
        packet: Packet,
    ) -> Option<impl Future<Output = io::Result<()>> + '_> {
        match self {
            #[cfg(any(test, feature = "tun", feature = "vless-inbound"))]
            Self::DropWhenFull(tx) => {
                let len = packet.1.len();
                UdpQueueDrops::enqueue(_drops, tx, packet, len);
                None
            }
            #[cfg(feature = "hysteria2-inbound")]
            Self::Hysteria(tx, limit) => {
                let len = packet.1.len();
                UdpQueueDrops::enqueue_flow(_drops, tx, HyReply::Routed(packet), len, *limit);
                None
            }
            #[cfg(feature = "vless-inbound")]
            Self::Xudp(_, tx) => send_or_wait(tx, vless::xudp::Response::Routed(packet))
                .map(futures_util::future::Either::Right),
            #[cfg(feature = "vless-inbound")]
            Self::Backpressure(tx) => {
                send_or_wait(tx, packet).map(futures_util::future::Either::Left)
            }
            #[cfg(not(feature = "vless-inbound"))]
            Self::Backpressure(tx) => send_or_wait(tx, packet),
        }
    }

    async fn deliver(&self, drops: &AtomicU64, packet: Packet) -> io::Result<()> {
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

// A 16 Mbit/s sender can deliver ~195 packets of 160 bytes in one 15.6 ms
// scheduling interval. Only small payloads may use the extra slots.
#[cfg(any(test, feature = "tun", feature = "hysteria2-inbound"))]
pub(crate) const UDP_BURST_QUEUE: usize = 256;
pub(crate) const BURST_PAYLOAD: usize = 256;
pub(crate) const UDP_FLOW_QUEUE: usize = 16;
const UDP_LARGE_QUEUE: usize = 4;
const UDP_SMALL_PAYLOAD: usize = 2048;

#[derive(Default)]
pub(crate) struct UdpQueueDrops {
    pub input: AtomicU64,
    pub to_flow: AtomicU64,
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

    #[cfg(any(test, feature = "tun", feature = "vless-inbound"))]
    pub fn enqueue<T>(counter: &AtomicU64, sender: &mpsc::Sender<T>, packet: T, len: usize) {
        Self::enqueue_flow(counter, sender, packet, len, UDP_FLOW_QUEUE);
    }

    pub fn enqueue_flow<T>(
        counter: &AtomicU64,
        sender: &mpsc::Sender<T>,
        packet: T,
        len: usize,
        normal: usize,
    ) {
        let limit = if len > UDP_SMALL_PAYLOAD {
            UDP_LARGE_QUEUE
        } else {
            normal
        };
        if let Some(permit) = Self::reserve(counter, sender, len, limit) {
            permit.send(packet);
        }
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

/// One bounded worker per destination. Every new mapping is routed independently.
pub(crate) async fn dispatch(
    shared: &Arc<Shared>,
    inbound: &str,
    peer: Option<crate::process::Peer>,
    mut packets: mpsc::Receiver<Packet>,
    responses: Replies,
) {
    let mut destinations =
        Destinations::new(shared, inbound, peer, responses, packets.max_capacity());
    loop {
        tokio::select! {
            _ = destinations.workers.join_next(), if !destinations.workers.is_empty() => {
                destinations.reap();
            }
            packet = packets.recv() => {
                let Some((dst, data)) = packet else { break };
                destinations.route(dst, data, UDP_FLOW_QUEUE);
            }
        }
    }
}

struct Destinations<'a> {
    shared: &'a Arc<Shared>,
    inbound: &'a str,
    peer: Option<crate::process::Peer>,
    responses: Replies,
    capacity: usize,
    flows: HashMap<Target, mpsc::Sender<Bytes>>,
    workers: JoinSet<()>,
}

impl<'a> Destinations<'a> {
    fn new(
        shared: &'a Arc<Shared>,
        inbound: &'a str,
        peer: Option<crate::process::Peer>,
        responses: Replies,
        capacity: usize,
    ) -> Self {
        Self {
            shared,
            inbound,
            peer,
            responses,
            capacity,
            flows: HashMap::new(),
            workers: JoinSet::new(),
        }
    }

    fn reap(&mut self) {
        self.flows.retain(|_, sender| !sender.is_closed());
    }

    fn route(&mut self, dst: Target, data: Bytes, normal_limit: usize) {
        if let Some(active) = self.flows.get(&dst).filter(|sender| !sender.is_closed()) {
            let len = data.len();
            UdpQueueDrops::enqueue_flow(
                &self.shared.udp_queue_drops.destination,
                active,
                data,
                len,
                normal_limit,
            );
            return;
        }
        self.reap();
        if self.flows.len() >= 32 {
            return;
        }
        let (send, recv) = mpsc::channel(self.capacity);
        let _ = send.try_send(data);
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
    }
}

/// The QUIC router already buffers an association. Dispatch each datagram
/// directly, without a second channel that the same task would have to drain.
#[cfg(feature = "hysteria2-inbound")]
pub(crate) async fn dispatch_hysteria(
    shared: &Arc<Shared>,
    inbound: &str,
    mut session: mvpn_hysteria2::UdpSession,
) -> io::Result<()> {
    let normal_limit = session.normal_queue_limit();
    let (back, mut replies) = mpsc::channel::<HyReply>(UDP_BURST_QUEUE);
    let mut destinations = Destinations::new(
        shared,
        inbound,
        None,
        Replies::Hysteria(back, normal_limit),
        UDP_BURST_QUEUE,
    );
    loop {
        tokio::select! {
            _ = tokio::time::sleep(UDP_IDLE) => return Ok(()),
            _ = destinations.workers.join_next(), if !destinations.workers.is_empty() => {
                destinations.reap();
            }
            packet = session.recv_authority() => {
                let (address, data) = packet?;
                destinations.route(Target::from_authority(&address)?, data, normal_limit);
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

    pub(crate) fn send(self, session: &mvpn_hysteria2::UdpSession) -> io::Result<()> {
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

async fn recv_direct(socket: &UdpSocket, buffer: &mut Vec<u8>) -> io::Result<Bytes> {
    // recv_buf appends to the spare capacity. Keep room for a full datagram
    // without first writing zeroes to every page of every flow's buffer.
    buffer.clear();
    socket.recv_buf(buffer).await?;
    Ok(Bytes::copy_from_slice(buffer))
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
            if let Ok(response) = flow.context.dns_reply(&q, true).await {
                timeout(
                    UDP_IDLE,
                    replies.deliver(counter, (dst.clone(), response.into())),
                )
                .await??;
            }
        }
        return Ok(());
    };
    let concrete;
    let dst = if let Some(ip) = flow.addresses.first() {
        concrete = Target::new(&ip.to_string(), flow.target.port)?;
        &concrete
    } else {
        &flow.target
    };
    match out.kind.as_str() {
        "direct" => {
            let socket = timeout(DEADLINE, async {
                let addresses = if flow.addresses.is_empty() {
                    flow.context.direct_ips(Some(out), &dst.host).await?
                } else {
                    flow.addresses.clone()
                };
                let mut last = invalid("no reachable UDP destination address");
                for ip in addresses {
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
                let address =
                    Target::new(&source.ip().to_string(), source.port())?.parsed_authority()?;
                let mut buffer = bytes::BytesMut::new();
                let mut spare = bytes::BytesMut::new();
                let mut stalled = false;
                loop {
                    tokio::select! {
                        _ = tokio::time::sleep(UDP_IDLE) => return Ok(()),
                        dat = recv.recv() => {
                            let Some(data) = dat else { return Ok(()) };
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
            let source = Target::new(&source.ip().to_string(), source.port())?;
            let mut buffer = Vec::with_capacity(u16::MAX as usize);
            let mut pending = pin!(None);
            loop {
                tokio::select! {
                    _=tokio::time::sleep(UDP_IDLE)=>break,
                    dat=recv.recv_record()=>{
                        let Some((d,quote))=dat else{break};
                        #[cfg(not(feature = "tun"))]
                        let _ = quote;
                        #[cfg(feature = "tun")]
                        if let Some(ref q)=quote && fragmentation!=Some(q.can_fragment){
                            crate::tun::direct_mtu::fragmentation(&socket,v6,q.can_fragment)?;
                            fragmentation=Some(q.can_fragment);
                        }
                        let sent = socket.send(&d).await;
                        #[cfg(feature = "tun")]
                        if let Err(error) = &sent && let Some(report) = ptb.as_ref()
                            && crate::tun::direct_mtu::too_large(error)
                        {
                            if let Some(q) = quote
                                && let Some(mtu) = crate::tun::direct_mtu::inner_limit(&socket, v6, &q, d.len())
                            {
                                let _ = report.try_send((q.bytes.to_vec(), mtu));
                            }
                            continue;
                        }
                        sent?;
                        flow.sent(d.len());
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
                        pending.set(replies.offer(counter, (source.clone(), packet)));
                    }
                }
            }
        }
        "hysteria2" => {
            let mut session = timeout(DEADLINE, flow.snapshot.hy_udp(&flow.context, out)).await??;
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
                        pending.set(replies.offer(counter, (Target::from_authority(&src)?,d)));
                    }
                }
            }
        }
        "vless" => {
            let stream = timeout(
                DEADLINE,
                out.dial_vless(&flow.context, dst, vless::Command::Udp),
            )
            .await??;
            let xudp = out.tls.reality.is_some();
            let (mut r, mut w) = tokio::io::split(stream);
            let idle = AssociationIdle::new();
            let upload = async {
                let mut first = true;
                let mut encoder = vless::xudp::Encoder::default();
                while let Some(d) = recv.recv().await {
                    idle.record_packet();
                    if xudp {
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
                        Some((host, port)) => Target::new(&host, port)?,
                        None => dst.clone(),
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

    fn response(seq: u8) -> Packet {
        (
            Target::new("192.0.2.1", 53).unwrap(),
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
        assert_eq!(rx.recv().await.unwrap().1, response(0).1);
        assert!(futures_util::poll!(pin!(flush_reply(second.as_mut()))).is_pending());
        flush_reply(first.as_mut()).await.unwrap();
        assert_eq!(rx.recv().await.unwrap().1, response(1).1);
        flush_reply(second.as_mut()).await.unwrap();
        for i in 2..6 {
            assert_eq!(rx.try_recv().unwrap().1, response(i).1);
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
        assert_eq!(rx.try_recv().unwrap().1, response(1).1);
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
    async fn direct_udp_reuse_preserves_queued_packets_and_lengths() -> io::Result<()> {
        let first = UdpSocket::bind("127.0.0.1:0").await?;
        let second = UdpSocket::bind("127.0.0.1:0").await?;
        first.connect(second.local_addr()?).await?;
        second.connect(first.local_addr()?).await?;

        let mut buffer = Vec::with_capacity(u16::MAX as usize);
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
