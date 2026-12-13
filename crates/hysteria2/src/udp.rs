use bytes::{Buf, Bytes};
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
const RECEIVE_QUEUE: usize = 16;
const LARGE_QUEUE: usize = 4;
const SMALL_PAYLOAD: usize = 2048;
const IDLE: Duration = Duration::from_secs(60);
type Packet = (String, Bytes);

struct Fragment {
    session: u32,
    packet: u16,
    index: u8,
    count: u8,
    address: String,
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
        let address = String::from_utf8(buf.split_to(len).to_vec()).ok()?;
        wire::address(&address).ok()?;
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
    address: String,
    created: Instant,
    size: usize,
    parts: Vec<Option<Bytes>>,
}

struct Slot {
    sender: mpsc::Sender<Packet>,
    generation: Arc<()>,
    queue_drops: Arc<AtomicU64>,
    pending: Vec<Pending>,
    active: Instant,
}

impl Slot {
    fn reserve(&self, len: usize) -> Option<mpsc::Permit<'_, Packet>> {
        // The router is the only producer. Bound the number of large queued
        // datagrams even when the channel has room for a burst of small ones.
        if self.sender.is_closed() {
            return None;
        }
        if len > SMALL_PAYLOAD && self.sender.max_capacity() - self.sender.capacity() >= LARGE_QUEUE
        {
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

    fn push(&mut self, f: Fragment) {
        self.active = Instant::now();
        if f.count == 1 {
            if let Some(permit) = self.reserve(f.data.len()) {
                permit.send((f.address, f.data));
            }
            return;
        }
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
        if p.address != f.address || p.parts.len() != usize::from(f.count) {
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
        let Some(permit) = self.reserve(p.size) else {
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
    conn: quinn::Connection,
    table: Mutex<HashMap<u32, Slot>>,
    next: AtomicU32,
}

impl Router {
    pub(crate) fn new(conn: quinn::Connection) -> Arc<Self> {
        Arc::new(Self {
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
        loop {
            tokio::select! {
                packet = self.conn.read_datagram() => {
                    let Ok(bytes) = packet else { break };
                    let Some(f) = Fragment::parse(bytes) else { continue };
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
                    if let Some(slot) = table.get_mut(&f.session) { slot.push(f); }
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

impl UdpSession {
    pub fn send(&self, destination: &str, data: &[u8]) -> io::Result<()> {
        wire::address(destination)?;
        if data.len() > MAX_PAYLOAD {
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

        let mut header = Vec::new();
        header.extend_from_slice(&self.id.to_be_bytes());
        header.extend_from_slice(&self.packet.fetch_add(1, Ordering::Relaxed).to_be_bytes());
        header.extend_from_slice(&[0, 1]);
        wire::put_number(destination.len(), &mut header);
        header.extend_from_slice(destination.as_bytes());
        let mtu = self
            .conn
            .max_datagram_size()
            .ok_or_else(|| invalid("QUIC datagrams unavailable"))?;
        let part_size = mtu
            .checked_sub(header.len())
            .filter(|n| *n != 0)
            .ok_or_else(|| invalid("destination exceeds path MTU"))?;
        let parts = data.len().div_ceil(part_size).max(1);
        header[7] = u8::try_from(parts).map_err(|_| invalid("UDP fragment count exceeds limit"))?;
        for index in 0..parts {
            header[6] = index as u8;
            let mut datagram = header.clone();
            datagram.extend_from_slice(
                &data[index * part_size..data.len().min((index + 1) * part_size)],
            );
            self.conn
                .send_datagram(Bytes::from(datagram))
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
            address: "example.org:53".into(),
            data: Bytes::from_static(data),
        }
    }
    #[test]
    fn reorder_duplicates_and_conflicting_destination() {
        let (sender, mut receiver) = mpsc::channel(3);
        let mut slot = Slot {
            sender,
            generation: Arc::new(()),
            queue_drops: Arc::default(),
            pending: Vec::new(),
            active: Instant::now(),
        };
        slot.push(fragment(1, b"second"));
        slot.push(fragment(1, b"duplicate"));
        let mut different = fragment(0, b"wrong");
        different.address = "different.test:53".into();
        slot.push(different);
        assert!(receiver.try_recv().is_err());
        slot.push(fragment(0, b"first"));
        assert_eq!(
            receiver.try_recv().unwrap(),
            ("example.org:53".into(), Bytes::from_static(b"firstsecond"))
        );
        let mut huge = fragment(0, b"");
        huge.data = Bytes::from(vec![0; MAX_PAYLOAD]);
        slot.push(huge);
        slot.push(fragment(1, b"overflow"));
        assert!(receiver.try_recv().is_err());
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
        let (sender, mut receiver) = mpsc::channel(RECEIVE_QUEUE);
        let slot = Slot {
            sender,
            generation: Arc::new(()),
            queue_drops: Arc::default(),
            pending: Vec::new(),
            active: Instant::now(),
        };
        let large = SMALL_PAYLOAD + 1;
        for _ in 0..LARGE_QUEUE {
            slot.reserve(large)
                .unwrap()
                .send((String::new(), Bytes::from(vec![0; large])));
        }
        assert!(slot.reserve(large).is_none());
        for _ in LARGE_QUEUE..RECEIVE_QUEUE {
            slot.reserve(1)
                .unwrap()
                .send((String::new(), Bytes::from_static(&[0])));
        }
        assert!(slot.reserve(1).is_none());
        assert_eq!(slot.queue_drops.load(Ordering::Relaxed), 2);
        receiver.close();
        assert!(slot.reserve(1).is_none());
        assert_eq!(slot.queue_drops.load(Ordering::Relaxed), 2);
    }

    #[test]
    fn unfragmented_payload_keeps_the_quic_buffer() {
        let (sender, mut receiver) = mpsc::channel(1);
        let mut slot = Slot {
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
