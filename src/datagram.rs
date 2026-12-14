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
    #[cfg(any(
        test,
        feature = "tun",
        feature = "vless-inbound",
        feature = "hysteria2-inbound"
    ))]
    DropWhenFull(mpsc::Sender<Packet>),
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
            #[cfg(any(
                test,
                feature = "tun",
                feature = "vless-inbound",
                feature = "hysteria2-inbound"
            ))]
            Self::DropWhenFull(tx) => {
                let len = packet.1.len();
                UdpQueueDrops::enqueue(_drops, tx, packet, len);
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
const BURST_PAYLOAD: usize = 256;
pub(crate) const UDP_FLOW_QUEUE: usize = 16;
const UDP_LARGE_QUEUE: usize = 4;
const UDP_SMALL_PAYLOAD: usize = 2048;

#[derive(Default)]
pub(crate) struct UdpQueueDrops {
    pub input: AtomicU64,
    pub to_flow: AtomicU64,
    pub to_client: AtomicU64,
    pub output: AtomicU64,
    pub hy_input: AtomicU64,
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

    pub fn report(&self) {
        tracing::debug!(
            input = self.input.load(Ordering::Relaxed),
            to_flow = self.to_flow.load(Ordering::Relaxed),
            to_client = self.to_client.load(Ordering::Relaxed),
            output = self.output.load(Ordering::Relaxed),
            "TUN UDP queue drops"
        );
        tracing::debug!(
            hysteria_input = self.hy_input.load(Ordering::Relaxed),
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
    let capacity = packets.max_capacity();
    let mut flows: HashMap<Target, mpsc::Sender<Bytes>> = HashMap::new();
    let mut workers = JoinSet::new();
    loop {
        tokio::select! {
            _=workers.join_next(),if !workers.is_empty()=>{flows.retain(|_,s|!s.is_closed());}
            packet=packets.recv()=>{
                let Some((dst,data))=packet else {break};
                if let Some(active)=flows.get(&dst).filter(|s|!s.is_closed()){
                    let len = data.len();
                    UdpQueueDrops::enqueue(&shared.udp_queue_drops.destination, active, data, len);
                    continue;
                }
                flows.retain(|_,s|!s.is_closed());
                if flows.len()>=32 {continue;}
                let (send,recv)=mpsc::channel(capacity);let _=send.try_send(data);flows.insert(dst.clone(),send);
                let responses=responses.clone();let owner=shared.clone();let tag=inbound.to_owned();
                workers.spawn(async move{
                    let mut packets=crate::sniff::UdpPackets::new(recv);
                    let Ok(flow)=owner.flow_with(&tag,&dst,"udp",None,peer,&mut packets).await else{return};
                    tokio::select!{_=flow.cancel.cancelled()=>{},_=forward(&flow,&dst,packets,responses,None)=>{}}
                });
            }
        }
    }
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
            let destination = dst.authority();
            let mut pending = pin!(None);
            loop {
                tokio::select! {
                    _=tokio::time::sleep(UDP_IDLE)=>break,
                    dat=recv.recv_frame()=>{
                    let Some((frame, offset))=dat else{break};
                    let size=frame.len()-offset;
                    session.send_frame(&destination,frame,offset)?;
                    flow.sent(size);
                }
                    done=flush_reply(pending.as_mut()), if pending.is_some()=>{
                        done?;
                        pending.set(None);
                    }
                    packet=session.recv_bytes(), if pending.is_none()=>{
                        let (src,d)=packet?;flow.received(d.len());
                        pending.set(replies.offer(counter, (Target::parse(&src)?,d)));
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
