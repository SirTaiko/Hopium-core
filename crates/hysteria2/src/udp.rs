use bytes::{Buf, BufMut, Bytes, BytesMut};
use http::uri::Authority;
use std::{
    collections::HashMap,
    io,
    sync::{
        Arc, Mutex, Weak,
        atomic::{AtomicU16, AtomicU32, AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};
use tokio::sync::mpsc;

#[cfg(feature = "server")]
use crate::Request;
use crate::{client, invalid, wire};

const MAX_OUTGOING_SESSIONS: usize = 128;
// Dropping a local UDP association sends no close frame. Allow one
// generation of replacement IDs while the previous ones age out.
#[cfg(feature = "server")]
const MAX_INCOMING_SESSIONS: usize = 2 * MAX_OUTGOING_SESSIONS;
const MAX_PAYLOAD: usize = 65_507;
const RECEIVE_QUEUE: usize = 256;
const BURST_PAYLOAD: usize = 256;
const NORMAL_QUEUE: usize = 16;
const SERVER_QUEUE: usize = 64;
const LARGE_QUEUE: usize = 4;
const SMALL_PAYLOAD: usize = 2048;
const IDLE: Duration = Duration::from_secs(60);
type Packet = (Authority, Bytes);

struct Fragment {
    session: u32,
    packet: u16,
    index: u8,
    count: u8,
    address: Authority,
    data: Bytes,
}

impl Fragment {
    fn parse(mut buf: Bytes) -> Option<Self> {
        if buf.len() < 9 {
            return None;
        }
        let session = buf.get_u32();
        let packet = buf.get_u16();
        let index = buf.get_u8();
        let count = buf.get_u8();
        if count == 0 || (count > 1 && index >= count) {
            return None;
        }
        let len = wire::from_bytes(&mut buf)?;
        if len > wire::MAX_ADDRESS || len > buf.len() {
            return None;
        }
        let address = Authority::from_maybe_shared(buf.split_to(len)).ok()?;
        wire::validate(&address).ok()?;
        if buf.len() > MAX_PAYLOAD {
            return None;
        }
        Some(Self {
            session,
            packet,
            index,
            count,
            address,
            data: buf,
        })
    }
}

struct Pending {
    id: u16,
    address: Authority,
    created: Instant,
    size: usize,
    parts: Vec<Option<Bytes>>,
}

struct Slot {
    normal_queue: usize,
    sender: mpsc::Sender<Packet>,
    generation: Arc<()>,
    queue_drops: Arc<AtomicU64>,
    pending: Vec<Pending>,
    active: Instant,
}

impl Slot {
    fn reserve(&self, len: usize, address_len: usize) -> Option<mpsc::Permit<'_, Packet>> {
        // The router is the only producer. Bound the number of large queued
        // datagrams even when the channel has room for a burst of small ones.
        if self.sender.is_closed() {
            return None;
        }
        let limit = if len > SMALL_PAYLOAD {
            LARGE_QUEUE
        } else if len <= BURST_PAYLOAD && address_len <= BURST_PAYLOAD {
            RECEIVE_QUEUE
        } else {
            self.normal_queue
        };
        if limit < RECEIVE_QUEUE && self.sender.max_capacity() - self.sender.capacity() >= limit {
            self.queue_drops.fetch_add(1, Ordering::Relaxed);
            return None;
        }
        match self.sender.try_reserve() {
            Ok(permit) => Some(permit),
            Err(mpsc::error::TrySendError::Full(())) => {
                self.queue_drops.fetch_add(1, Ordering::Relaxed);
                None
            }
            Err(mpsc::error::TrySendError::Closed(())) => None,
        }
    }

    /// Hint to the router only when an ordinary datagram fills the budget.
    /// A stalled consumer never causes a yield for every subsequent drop.
    fn push(&mut self, f: Fragment) -> bool {
        self.active = Instant::now();
        if f.count != 1 {
            self.reassemble(f);
            return false;
        }
        let len = f.data.len();
        let Some(permit) = self.reserve(len, f.address.as_str().len()) else {
            return false;
        };
        let full = len > BURST_PAYLOAD
            && len <= SMALL_PAYLOAD
            && self.sender.max_capacity() - self.sender.capacity() == self.normal_queue;
        permit.send((f.address, f.data));
        full
    }

    fn reassemble(&mut self, f: Fragment) {
        self.pending
            .retain(|p| p.created.elapsed() < Duration::from_secs(3));
        let index = match self.pending.iter().position(|p| p.id == f.packet) {
            Some(i) => i,
            None => {
                if self.pending.len() >= 2 {
                    self.pending.remove(0);
                }
                self.pending.push(Pending {
                    id: f.packet,
                    address: f.address.clone(),
                    created: Instant::now(),
                    size: 0,
                    parts: vec![None; usize::from(f.count)],
                });
                self.pending.len() - 1
            }
        };
        let p = &mut self.pending[index];
        // Authority equality ignores ASCII case. Fragments must match byte for byte.
        if p.address.as_str() != f.address.as_str() || p.parts.len() != usize::from(f.count) {
            return;
        }
        if p.parts[usize::from(f.index)].is_some() {
            return;
        }
        p.size += f.data.len();
        if p.size > MAX_PAYLOAD {
            self.pending.remove(index);
            return;
        }
        p.parts[usize::from(f.index)] = Some(f.data);
        if p.parts.iter().any(Option::is_none) {
            return;
        }
        let p = self.pending.remove(index);
        let Some(permit) = self.reserve(p.size, p.address.as_str().len()) else {
            return;
        };
        let mut data = Vec::with_capacity(p.size);
        for part in p.parts.into_iter().flatten() {
            data.extend_from_slice(&part);
        }
        permit.send((p.address, Bytes::from(data)));
    }
}

pub(crate) struct Router {
    normal_queue: usize,
    conn: quinn::Connection,
    table: Mutex<HashMap<u32, Slot>>,
    next: AtomicU32,
}

impl Router {
    pub(crate) fn new(conn: quinn::Connection, udp_burst: bool) -> Arc<Self> {
        Arc::new(Self {
            normal_queue: if udp_burst {
                SERVER_QUEUE
            } else {
                NORMAL_QUEUE
            },
            conn,
            table: Mutex::default(),
            next: AtomicU32::new(1),
        })
    }

    fn session(self: &Arc<Self>, id: u32, table: &mut HashMap<u32, Slot>) -> UdpSession {
        let (sender, receiver) = mpsc::channel(RECEIVE_QUEUE);
        let generation = Arc::new(());
        let queue_drops = Arc::new(AtomicU64::new(0));
        table.insert(
            id,
            Slot {
                normal_queue: self.normal_queue,
                sender,
                generation: generation.clone(),
                queue_drops: queue_drops.clone(),
                pending: Vec::new(),
                active: Instant::now(),
            },
        );
        UdpSession {
            conn: self.conn.clone(),
            table: Arc::downgrade(self),
            generation,
            queue_drops,
            id,
            receiver,
            packet: AtomicU16::new(1),
            _client: None,
        }
    }

    pub(crate) fn open(
        self: &Arc<Self>,
        lifetime: Arc<client::Lifetime>,
    ) -> io::Result<UdpSession> {
        if self.conn.close_reason().is_some() {
            return Err(invalid("Hysteria2 connection closed"));
        }
        let mut table = self.table.lock().unwrap();
        if table.len() >= MAX_OUTGOING_SESSIONS {
            return Err(invalid("Hysteria2 UDP session limit"));
        }
        let id = loop {
            let next = self.next.fetch_add(1, Ordering::Relaxed);
            if !table.contains_key(&next) {
                break next;
            }
        };
        let mut session = self.session(id, &mut table);
        session._client = Some(lifetime);
        Ok(session)
    }

    pub(crate) async fn run(
        self: Arc<Self>,
        #[cfg(feature = "server")] inbound: Option<mpsc::Sender<Request>>,
    ) {
        #[cfg(feature = "server")]
        let accept = inbound.is_some();
        #[cfg(not(feature = "server"))]
        let accept = false;
        let mut clock = tokio::time::interval(Duration::from_secs(5));
        // A single router drains this connection. Bound each turn and keep
        // the idle timer in the select even under continuous receive traffic.
        const BATCH: usize = 8;
        let mut batch = Vec::with_capacity(BATCH);
        loop {
            tokio::select! {
                packet = self.conn.read_datagrams(&mut batch, BATCH) => {
                    if packet.is_err() { break; }
                    for bytes in batch.drain(..) {
                        let Some(f) = Fragment::parse(bytes) else { continue };
                        let full = {
                            let mut table = self.table.lock().unwrap();
                            #[cfg(feature = "server")]
                            if !table.contains_key(&f.session) {
                                let Some(sender) = inbound.as_ref() else { continue };
                                if table.len() >= MAX_INCOMING_SESSIONS { continue; }
                                // Reserve the queue slot before creating the session; dropping it
                                // under this lock would attempt to remove the same entry.
                                let Ok(permit) = sender.try_reserve() else { continue };
                                let session = self.session(f.session, &mut table);
                                permit.send(Request::Udp(session));
                            }
                            table.get_mut(&f.session).is_some_and(|slot| slot.push(f))
                        };
                        if full && !accept {
                            tokio::task::yield_now().await;
                        }
                    }
                }
                _ = clock.tick(), if accept => {
                    self.table.lock().unwrap().retain(|_, entry| entry.active.elapsed() < IDLE);
                }
            }
        }
        self.table.lock().unwrap().clear();
    }
}

/// One multiplexed, unreliable, bidirectional UDP association.
pub struct UdpSession {
    conn: quinn::Connection,
    table: Weak<Router>,
    generation: Arc<()>,
    queue_drops: Arc<AtomicU64>,
    id: u32,
    packet: AtomicU16,
    receiver: mpsc::Receiver<Packet>,
    _client: Option<Arc<client::Lifetime>>,
}

fn header_size(destination: &str) -> usize {
    const _: () = assert!(wire::MAX_ADDRESS < 16384);
    let width = if destination.len() < 64 { 1 } else { 2 };
    8 + width + destination.len()
}

// Only fragments participate in reassembly. Whole datagrams must not
// advance the 16-bit sequence while a previous group is still in flight.
fn packet_number(next: &AtomicU16, destination: &str, size: usize, mtu: usize) -> u16 {
    if size <= mtu.saturating_sub(header_size(destination)) {
        return 0;
    }
    next.fetch_add(1, Ordering::Relaxed)
}

fn write_header(
    dst: &mut impl BufMut,
    session: u32,
    packet: u16,
    index: u8,
    count: u8,
    destination: &str,
) {
    dst.put_u32(session);
    dst.put_u16(packet);
    dst.put_u8(index);
    dst.put_u8(count);
    wire::put_number(destination.len(), dst);
    dst.put_slice(destination.as_bytes());
}

/// Reuse any prefix left by the IP and UDP headers. Never include bytes from
/// the old headers on the wire. Retain the original on the slow path.
fn prepend<T: AsRef<[u8]>>(
    session: u32,
    packet: u16,
    destination: &str,
    frame: T,
    offset: usize,
    mtu: usize,
    edit: impl FnOnce(T) -> Result<BytesMut, T>,
) -> Result<Bytes, T> {
    let n = header_size(destination);
    if offset < n || n >= mtu || frame.as_ref().len() - offset > mtu - n {
        return Err(frame);
    }
    let mut bytes = edit(frame)?;
    bytes.advance(offset - n);
    write_header(&mut &mut bytes[..n], session, packet, 0, 1, destination);
    Ok(bytes.freeze())
}

/// The address has already been checked and is at most 2048 bytes, so
/// its QUIC length uses one or two bytes. Build each packet in one allocation.
fn datagrams<'a>(
    session: u32,
    packet: u16,
    destination: &'a str,
    data: &'a [u8],
    mtu: usize,
) -> io::Result<impl Iterator<Item = Bytes> + 'a> {
    let header = header_size(destination);
    let part_size = mtu
        .checked_sub(header)
        .filter(|n| *n != 0)
        .ok_or_else(|| invalid("destination exceeds path MTU"))?;
    let count = u8::try_from(data.len().div_ceil(part_size).max(1))
        .map_err(|_| invalid("UDP fragment count exceeds limit"))?;
    Ok((0..count).map(move |index| {
        let start = usize::from(index) * part_size;
        let part = &data[start..data.len().min(start + part_size)];
        let mut wire_data = Vec::with_capacity(header + part.len());
        write_header(&mut wire_data, session, packet, index, count, destination);
        wire_data.extend_from_slice(part);
        Bytes::from(wire_data)
    }))
}

impl UdpSession {
    /// Budget for ordinary datagrams, so a downstream dispatcher can absorb
    /// the same burst without increasing its limit for fragmented datagrams.
    #[cfg(feature = "server")]
    pub fn normal_queue_limit(&self) -> usize {
        self.table
            .upgrade()
            .map_or(NORMAL_QUEUE, |router| router.normal_queue)
    }

    pub fn send(&self, destination: &str, data: &[u8]) -> io::Result<()> {
        wire::address(destination)?;
        let (id, mtu) = self.prepare(data.len(), destination)?;
        self.submit(id, mtu, destination, data)
    }

    /// Send the payload beginning at `offset`. An exclusive packet may lend
    /// its prefix to the Hysteria2 header. Shared, short and fragmented
    /// packets use the ordinary encoder.
    pub fn send_frame(&self, destination: &str, frame: Bytes, offset: usize) -> io::Result<()> {
        let parsed = destination
            .parse()
            .map_err(|_| invalid("invalid Hysteria2 destination"))?;
        self.send_frame_to(&parsed, frame, offset)
    }

    /// As `send_frame`, but reuse the parsed address for a series of packets.
    pub fn send_frame_to(
        &self,
        destination: &Authority,
        frame: Bytes,
        offset: usize,
    ) -> io::Result<()> {
        self.send_buffer(destination, frame, offset, Bytes::try_into_mut)
    }

    /// Like `send_frame_to`, retaining an exclusive slice of a shared allocation.
    /// The caller can keep using the remaining portion of its receive buffer.
    pub fn send_mut_frame_to(
        &self,
        destination: &Authority,
        frame: BytesMut,
        offset: usize,
    ) -> io::Result<()> {
        self.send_buffer(destination, frame, offset, Ok)
    }

    fn send_buffer<T: AsRef<[u8]>>(
        &self,
        destination: &Authority,
        frame: T,
        offset: usize,
        edit: impl FnOnce(T) -> Result<BytesMut, T>,
    ) -> io::Result<()> {
        let n = frame
            .as_ref()
            .len()
            .checked_sub(offset)
            .ok_or_else(|| invalid("invalid payload offset"))?;
        wire::validate(destination)?;
        let destination = destination.as_str();
        let (id, mtu) = self.prepare(n, destination)?;
        match prepend(self.id, id, destination, frame, offset, mtu, edit) {
            Ok(msg) => self.conn.send_datagram(msg).map_err(io::Error::other),
            Err(frame) => self.submit(id, mtu, destination, &frame.as_ref()[offset..]),
        }
    }

    fn prepare(&self, n: usize, destination: &str) -> io::Result<(u16, usize)> {
        if n > MAX_PAYLOAD {
            return Err(invalid("UDP payload exceeds limit"));
        }
        let router = self
            .table
            .upgrade()
            .ok_or_else(|| invalid("Hysteria2 UDP session closed"))?;
        let mut table = router.table.lock().unwrap();
        let slot = table
            .get_mut(&self.id)
            .filter(|s| Arc::ptr_eq(&s.generation, &self.generation))
            .ok_or_else(|| invalid("Hysteria2 UDP session expired"))?;
        slot.active = Instant::now();
        drop(table);

        let mtu = self
            .conn
            .max_datagram_size()
            .ok_or_else(|| invalid("QUIC datagrams unavailable"))?;
        let id = packet_number(&self.packet, destination, n, mtu);
        Ok((id, mtu))
    }

    fn submit(&self, id: u16, mtu: usize, destination: &str, data: &[u8]) -> io::Result<()> {
        for datagram in datagrams(self.id, id, destination, data, mtu)? {
            self.conn
                .send_datagram(datagram)
                .map_err(io::Error::other)?;
        }
        Ok(())
    }

    pub async fn recv(&mut self) -> io::Result<(String, Vec<u8>)> {
        let (address, data) = self.recv_bytes().await?;
        Ok((address, data.into()))
    }

    /// Receives a datagram while retaining the QUIC buffer for unfragmented payloads.
    pub async fn recv_bytes(&mut self) -> io::Result<(String, Bytes)> {
        let (authority, data) = self.recv_authority().await?;
        Ok((authority.as_str().to_owned(), data))
    }

    /// Receive a validated address and a datagram without re-parsing the address.
    /// Both values may share the QUIC receive buffer until dropped.
    pub async fn recv_authority(&mut self) -> io::Result<(Authority, Bytes)> {
        tokio::select! {
            p = self.receiver.recv() => p.ok_or_else(|| invalid("Hysteria2 UDP session expired")),
            _ = self.conn.closed() => Err(invalid("Hysteria2 connection closed")),
        }
    }
}

impl Drop for UdpSession {
    fn drop(&mut self) {
        if let Some(router) = self.table.upgrade() {
            let mut table = router.table.lock().unwrap();
            if table
                .get(&self.id)
                .is_some_and(|s| Arc::ptr_eq(&s.generation, &self.generation))
            {
                table.remove(&self.id);
            }
        }
        let queue_drops = self.queue_drops.load(Ordering::Relaxed);
        if queue_drops != 0 {
            tracing::debug!(
                session = self.id,
                queue_drops,
                "Hysteria2 UDP receive queue full"
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn fragment(index: u8, data: &'static [u8]) -> Fragment {
        Fragment {
            session: 8,
            packet: 18,
            count: 2,
            index,
            address: Authority::from_static("example.org:53"),
            data: Bytes::from_static(data),
        }
    }
    #[cfg(feature = "server")]
    #[tokio::test]
    async fn full_datagram_session_does_not_block_another_or_reuse_dropped_lease() -> io::Result<()> {
        tokio::time::timeout(Duration::from_secs(8), async {
            let cert = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()]).unwrap();
            let pem = cert.cert.pem();
            let auth = fastrand::u64(..).to_string();
            let config = crate::ServerConfig::new(
                &pem,
                &cert.signing_key.serialize_pem(),
                vec![auth.clone()],
            )?;
            let listener = crate::Server::bind(([127, 0, 0, 1], 0).into(), config)?;
            let client = crate::ClientConfig::new(
                "127.0.0.1".into(),
                listener.local_addr()?.port(),
                "localhost".into(),
                auth,
                Some(pem),
            )?
            .connect()
            .await?;

            const DEST: &str = "127.0.0.1:53";
            let idle = client.open_udp()?;
            idle.send(DEST, b"start")?;
            let crate::Request::Udp(mut stalled) = listener.accept().await? else {
                panic!("expected first session");
            };
            assert_eq!(stalled.recv().await?.1, b"start");
            let mut live = client.open_udp()?;
            live.send(DEST, b"next")?;
            let crate::Request::Udp(mut second) = listener.accept().await? else {
                panic!("expected second session");
            };
            assert_ne!(stalled.id, second.id);
            assert_eq!(second.recv().await?.1, b"next");
            // Saturate one session without consuming its queue.
            for n in 0..(RECEIVE_QUEUE + 32) {
                idle.send(DEST, &(n as u32).to_be_bytes())?;
                if n % 16 == 15 {
                    tokio::task::yield_now().await;
                }
            }
            while stalled.queue_drops.load(Ordering::Relaxed) == 0 {
                tokio::task::yield_now().await;
            }
            assert_eq!(stalled.receiver.len(), RECEIVE_QUEUE);
            {
                let read = second.recv();
                tokio::pin!(read);
                assert!(futures_util::poll!(read).is_pending());
            }
            for n in 0..4u8 {
                live.send(DEST, &[n])?;
                assert_eq!(second.recv().await?.1, [n]);
                second.send(DEST, &[n])?;
                assert_eq!(live.recv().await?.1, [n]);
            }
            let old = idle.id;
            drop((idle, stalled));
            let fresh = client.open_udp()?;
            assert_ne!(fresh.id, old);
            fresh.send(DEST, b"fresh")?;
            let crate::Request::Udp(mut third) = listener.accept().await? else {
                panic!("expected new session");
            };
            assert_eq!(third.recv().await?.1, b"fresh");
            drop((fresh, live, second, third, client));
            listener.shutdown().await;
            Ok::<_, io::Error>(())
        })
        .await?
    }

    #[cfg(feature = "server")]
    #[tokio::test]
    async fn whole_datagrams_leave_the_fragment_counter_untouched() -> io::Result<()> {
        tokio::time::timeout(Duration::from_secs(8), async {
            let cert = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()]).unwrap();
            let pem = cert.cert.pem();
            let auth = fastrand::u64(..).to_string();
            let config = crate::ServerConfig::new(
                &pem,
                &cert.signing_key.serialize_pem(),
                vec![auth.clone()],
            )?;
            let listener = crate::Server::bind(([127, 0, 0, 1], 0).into(), config)?;
            let client = crate::ClientConfig::new(
                "127.0.0.1".into(),
                listener.local_addr()?.port(),
                "localhost".into(),
                auth,
                Some(pem),
            )?
            .connect()
            .await?;
            let mut outgoing = client.open_udp()?;
            const DEST: &str = "127.0.0.1:53";
            let addr = Authority::from_static(DEST);
            let start = outgoing.packet.load(Ordering::Relaxed);
            outgoing.send(DEST, b"first")?;
            let crate::Request::Udp(mut incoming) = listener.accept().await? else {
                panic!("expected UDP");
            };
            assert_eq!(incoming.recv().await?, (DEST.to_owned(), b"first".to_vec()));
            assert_eq!(outgoing.packet.load(Ordering::Relaxed), start);

            check_mixed_datagrams(&mut outgoing, &mut incoming, &addr).await?;
            check_mixed_datagrams(&mut incoming, &mut outgoing, &addr).await?;
            drop((incoming, outgoing, client));
            listener.shutdown().await;
            Ok::<_, io::Error>(())
        })
        .await?
    }

    #[cfg(feature = "server")]
    async fn check_mixed_datagrams(
        tx: &mut UdpSession,
        rx: &mut UdpSession,
        addr: &Authority,
    ) -> io::Result<()> {
        for size in [160, 4096, 128, 8192, 900] {
            let mut frame = BytesMut::zeroed(64 + size);
            for (i, b) in frame[64..].iter_mut().enumerate() {
                *b = (i % 241) as u8;
            }
            let expected = frame[64..].to_vec();
            let next = tx.packet.load(Ordering::Relaxed);
            if matches!(size, 900 | 4096) {
                tx.send_frame_to(addr, frame.freeze(), 64)?;
            } else {
                tx.send_mut_frame_to(addr, frame, 64)?;
            }
            assert_eq!(rx.recv().await?, (addr.to_string(), expected));
            assert_eq!(
                tx.packet.load(Ordering::Relaxed),
                next.wrapping_add(u16::from(size > 1200))
            );
        }
        Ok(())
    }

    #[test]
    fn only_a_fragmented_group_consumes_a_number_at_the_mtu_boundary() {
        for width in [12, 63, 64, 128] {
            let address = "a".repeat(width - 3) + ":53";
            let mtu = 1200;
            let fit = mtu - header_size(&address);
            let seq = AtomicU16::new(1);
            let first = packet_number(&seq, &address, fit + 1, mtu);
            for _ in 0..u16::MAX {
                assert_eq!(packet_number(&seq, &address, fit, mtu), 0);
            }
            let second = packet_number(&seq, &address, fit + 1, mtu);
            assert_eq!((first, second), (1, 2));
            assert_eq!(seq.load(Ordering::Relaxed), 3);
        }
    }

    #[test]
    fn reorder_duplicates_and_conflicting_destination() {
        let (sender, mut receiver) = mpsc::channel(3);
        let mut slot = Slot {
            normal_queue: NORMAL_QUEUE,
            sender,
            generation: Arc::new(()),
            queue_drops: Arc::default(),
            pending: Vec::new(),
            active: Instant::now(),
        };
        slot.push(fragment(1, b"second"));
        slot.push(fragment(1, b"duplicate"));
        let mut different = fragment(0, b"wrong");
        different.address = Authority::from_static("different.test:53");
        slot.push(different);
        let mut changed_case = fragment(0, b"wrong");
        changed_case.address = Authority::from_static("EXAMPLE.org:53");
        slot.push(changed_case);
        assert!(receiver.try_recv().is_err());
        slot.push(fragment(0, b"first"));
        assert_eq!(
            receiver.try_recv().unwrap(),
            (
                Authority::from_static("example.org:53"),
                Bytes::from_static(b"firstsecond")
            )
        );
        let mut huge = fragment(0, b"");
        huge.data = Bytes::from(vec![0; MAX_PAYLOAD]);
        slot.push(huge);
        slot.push(fragment(1, b"overflow"));
        assert!(receiver.try_recv().is_err());
    }

    #[test]
    fn in_place_header_matches_encoder_and_never_reuses_shared_packets() {
        for len in [5, 17, 63, 64, 200, 2048] {
            let address = "a".repeat(len - 3) + ":53";
            let header = header_size(&address);
            for size in [0, 1, 160, 1199, 1472] {
                let payload: Vec<u8> = (0..size).map(|i| (i * 191) as u8).collect();
                for offset in [header, header + 1, header + 45] {
                    let mut data = vec![0x5a; offset + size];
                    data[offset..].copy_from_slice(&payload);
                    let frame = Bytes::from(data);
                    let shared = frame.clone();
                    let before = frame[offset..].as_ptr();
                    let mtu = (header + size).max(header + 1);
                    let frame = prepend(
                        95,
                        0xfffd,
                        &address,
                        frame,
                        offset,
                        mtu,
                        Bytes::try_into_mut,
                    )
                    .unwrap_err();
                    assert_eq!(frame, shared);
                    drop(shared);
                    let frame = prepend(
                        95,
                        0xfffd,
                        &address,
                        frame,
                        offset,
                        mtu - 1,
                        Bytes::try_into_mut,
                    )
                    .unwrap_err();
                    let frame = prepend(
                        95,
                        0xfffd,
                        &address,
                        frame,
                        header - 1,
                        mtu,
                        Bytes::try_into_mut,
                    )
                    .unwrap_err();
                    let result = prepend(
                        95,
                        0xfffd,
                        &address,
                        frame,
                        offset,
                        mtu,
                        Bytes::try_into_mut,
                    )
                    .unwrap();
                    assert_eq!(result[header..].as_ptr(), before);
                    let expected = datagrams(95, 0xfffd, &address, &payload, mtu)
                        .unwrap()
                        .next()
                        .unwrap();
                    assert_eq!(result, expected);

                    let mut pool = BytesMut::with_capacity(offset + size + 8);
                    pool.resize(offset, 0x5a);
                    pool.extend_from_slice(&payload);
                    let ptr = pool[offset..].as_ptr();
                    let frame = pool.split();
                    pool.extend_from_slice(b"retained");
                    let result = prepend(95, 0xfffd, &address, frame, offset, mtu, Ok).unwrap();
                    assert_eq!(result[header..].as_ptr(), ptr);
                    assert_eq!(result, expected);
                    assert_eq!(&pool[..], b"retained");
                }
            }
        }
    }

    #[test]
    fn encoded_datagrams_round_trip_across_length_and_mtu_boundaries() {
        let payload = (0..MAX_PAYLOAD)
            .map(|i| (i % 251) as u8)
            .collect::<Vec<_>>();
        for address_len in [15, 63, 64, 65, 254] {
            let address = format!("{}:53", "a".repeat(address_len - 3));
            let header = 8 + address_len + usize::from(address_len >= 64) + 1;
            let mtu = 1220;
            let usable = mtu - header;
            for size in [0, 1, 160, usable, usable + 1, MAX_PAYLOAD] {
                let mut reassembled = Vec::new();
                let parts = datagrams(17, u16::MAX, &address, &payload[..size], mtu).unwrap();
                let mut count = 0;
                for (i, packet) in parts.enumerate() {
                    assert!(packet.len() <= mtu);
                    let part = Fragment::parse(packet).unwrap();
                    assert_eq!((part.session, part.packet), (17, u16::MAX));
                    assert_eq!(usize::from(part.index), i);
                    assert_eq!(usize::from(part.count), size.div_ceil(usable).max(1));
                    assert_eq!(part.address.as_str(), address);
                    reassembled.extend_from_slice(&part.data);
                    count += 1;
                }
                assert_eq!(count, size.div_ceil(usable).max(1));
                assert_eq!(reassembled, payload[..size]);
            }
            assert!(datagrams(1, 0, &address, &[0], header).is_err());
            assert_eq!(
                datagrams(1, 0, &address, &[0; 255], header + 1)
                    .unwrap()
                    .count(),
                255
            );
            assert!(datagrams(1, 0, &address, &[0; 256], header + 1).is_err());
        }
    }

    #[test]
    fn address_and_data_reuse_the_datagram_and_preserve_wire_validation() {
        for address in [
            "example.org:53",
            "192.0.2.1:8080",
            "[2001:db8::1]:443",
            "EXAMPLE.test:1",
        ] {
            let frame = datagrams(5, 6, address, b"hello", 1400)
                .unwrap()
                .next()
                .unwrap();
            let start = header_size(address);
            let payload = frame.as_ptr().wrapping_add(start);
            let host = frame.as_ptr().wrapping_add(start - address.len());
            let fragment = Fragment::parse(frame).unwrap();
            assert_eq!(fragment.address.as_str(), address);
            assert_eq!(fragment.address.as_str().as_ptr(), host);
            assert_eq!(fragment.data.as_ptr(), payload);
            assert_eq!(fragment.data, &b"hello"[..]);
        }
        for address in [
            "",
            "a",
            "a:0",
            ":1",
            "x:65536",
            "user@x:53",
            "x:1/",
            "[::1",
            "x y:42",
        ] {
            assert!(wire::address(address).is_err());
            let frame = datagrams(5, 6, address, b"hello", 1400)
                .unwrap()
                .next()
                .unwrap();
            assert!(Fragment::parse(frame).is_none());
        }
        let mut frame = vec![0, 0, 0, 2, 0, 1, 0, 1, 4, 0xff, b':', b'5', b'3'];
        assert!(Fragment::parse(Bytes::copy_from_slice(&frame)).is_none());
        frame[9] = b'x';
        assert!(Fragment::parse(frame.into()).is_some());
    }

    #[test]
    fn rejects_truncated_and_impossible_datagrams() {
        for bytes in [
            &[][..],
            &[0; 8],
            &[0; 9],
            &[0, 0, 0, 0, 0, 0, 2, 2, 0],
            &[0, 0, 0, 0, 0, 0, 0, 1, 0xff],
        ] {
            assert!(Fragment::parse(Bytes::copy_from_slice(bytes)).is_none());
        }
    }

    #[test]
    fn receive_queue_accepts_small_bursts_and_limits_large_packets() {
        for normal_queue in [NORMAL_QUEUE, SERVER_QUEUE] {
            let (sender, mut receiver) = mpsc::channel(RECEIVE_QUEUE);
            let slot = Slot {
                normal_queue,
                sender,
                generation: Arc::new(()),
                queue_drops: Arc::default(),
                pending: Vec::new(),
                active: Instant::now(),
            };
            let large = SMALL_PAYLOAD + 1;
            for _ in 0..LARGE_QUEUE {
                slot.reserve(large, 16).unwrap().send((
                    Authority::from_static("example.org:53"),
                    Bytes::from(vec![0; large]),
                ));
            }
            assert!(slot.reserve(large, 16).is_none());
            for _ in LARGE_QUEUE..normal_queue {
                slot.reserve(SMALL_PAYLOAD, 16).unwrap().send((
                    Authority::from_static("example.org:53"),
                    Bytes::from(vec![0; SMALL_PAYLOAD]),
                ));
            }
            assert!(slot.reserve(BURST_PAYLOAD + 1, 16).is_none());
            assert!(slot.reserve(1, BURST_PAYLOAD + 1).is_none());
            for _ in normal_queue..RECEIVE_QUEUE {
                slot.reserve(BURST_PAYLOAD, 16).unwrap().send((
                    Authority::from_static("example.org:53"),
                    Bytes::from_static(&[0; BURST_PAYLOAD]),
                ));
            }
            assert!(slot.reserve(1, 16).is_none());
            assert_eq!(receiver.len(), RECEIVE_QUEUE);
            assert_eq!(slot.queue_drops.load(Ordering::Relaxed), 4);
            receiver.close();
            assert!(slot.reserve(1, 16).is_none());
            assert_eq!(slot.queue_drops.load(Ordering::Relaxed), 4);
        }
    }

    #[test]
    fn only_a_successful_fill_of_the_normal_queue_requests_a_turn() {
        let (sender, mut receiver) = mpsc::channel(RECEIVE_QUEUE);
        let mut slot = Slot {
            normal_queue: NORMAL_QUEUE,
            sender,
            generation: Arc::new(()),
            queue_drops: Arc::default(),
            pending: Vec::new(),
            active: Instant::now(),
        };
        let single = |data| Fragment {
            count: 1,
            ..fragment(0, data)
        };
        let packet = || single(&[9; 1152]);
        for _ in 1..NORMAL_QUEUE {
            assert!(!slot.push(packet()));
        }
        assert!(slot.push(packet()));
        assert!(!slot.push(packet()));
        assert_eq!(slot.queue_drops.load(Ordering::Relaxed), 1);
        receiver.try_recv().unwrap();
        assert!(slot.push(packet()));
        receiver.try_recv().unwrap();
        assert!(!slot.push(single(&[9; 160])));
        assert_eq!(receiver.len(), NORMAL_QUEUE);
    }

    #[test]
    fn unfragmented_payload_keeps_the_quic_buffer() {
        let (sender, mut receiver) = mpsc::channel(1);
        let mut slot = Slot {
            normal_queue: NORMAL_QUEUE,
            sender,
            generation: Arc::new(()),
            queue_drops: Arc::default(),
            pending: Vec::new(),
            active: Instant::now(),
        };
        let mut packet = fragment(0, b"");
        packet.count = 1;
        packet.data = Bytes::from(vec![7; 160]);
        let original = packet.data.clone();
        slot.push(packet);
        let (_, payload) = receiver.try_recv().unwrap();
        assert_eq!(payload, original);
        assert_eq!(payload.as_ptr(), original.as_ptr());
    }
}
