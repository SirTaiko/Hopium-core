//! TCP on the inner (application) side of a layer-3 tunnel. The original source
//! and destination remain the flow identity for routing and process matching.
use super::super::ip::{self, Ip, u16be};
use std::net::{IpAddr, SocketAddr};

pub(super) const FIN: u8 = 0x01;
pub(super) const SYN: u8 = 0x02;
pub(super) const RST: u8 = 0x04;
pub(super) const PSH: u8 = 0x08;
pub(super) const ACK: u8 = 0x10;

#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub(super) struct Key {
    pub app: SocketAddr,
    pub target: SocketAddr,
}

impl Key {
    pub fn ip_len(self) -> usize {
        if self.app.is_ipv4() { 20 } else { 40 }
    }
    pub fn mss(self, mtu: usize) -> usize {
        // TCP over IPv6 also has a 16-bit payload length. Keep the aggregate
        // inside 65535 bytes so both virtio and the ordinary device can carry it.
        mtu.min(65535).saturating_sub(self.ip_len() + 20).max(1)
    }
}

#[derive(Clone, Copy, Debug)]
pub(super) struct Segment<'a> {
    pub key: Key,
    pub seq: u32,
    pub ack: u32,
    pub flags: u8,
    pub window: u16,
    pub mss: Option<u16>,
    pub scale: Option<u8>,
    pub data: &'a [u8],
}

pub(super) fn u32be(b: &[u8]) -> u32 {
    u32::from_be_bytes(b[..4].try_into().unwrap())
}

impl<'a> Segment<'a> {
    pub fn parse(ip: Ip, packet: &'a [u8], partial: bool) -> Option<Self> {
        if ip.protocol != 6 || ip.fragment.is_some() {
            return None;
        }
        let tcp = packet.get(ip.header..ip.length)?;
        let base = tcp.get(..20)?;
        let header = usize::from(base[12] >> 4) * 4;
        let mut options = tcp.get(20..header)?;
        let ports = ip.ports(packet)?;
        if ports.0.port() == 0 || ports.1.port() == 0 {
            return None;
        }
        if partial {
            // Only a negotiated Linux virtio descriptor can supply such frames.
            if u16be(&base[16..]) != seed(packet, ip.header) {
                return None;
            }
        } else if ip::transport_sum(ip.src, ip.dst, 6, tcp) != 0 {
            return None;
        }
        let mut mss = None;
        let mut scale = None;
        while let Some(&kind) = options.first() {
            match kind {
                0 => break,
                1 => {
                    options = &options[1..];
                    continue;
                }
                _ => {}
            }
            let size = usize::from(*options.get(1)?);
            let value = options.get(2..size)?;
            match (kind, value) {
                (2, [a, b]) => {
                    let n = u16::from_be_bytes([*a, *b]);
                    if n == 0 {
                        return None;
                    }
                    mss = Some(n);
                }
                (3, [s]) => scale = Some((*s).min(14)),
                (2 | 3, _) => return None,
                _ => {}
            }
            options = &options[size..];
        }
        Some(Self {
            key: Key {
                app: ports.0,
                target: ports.1,
            },
            seq: u32be(&base[4..]),
            ack: u32be(&base[8..]),
            flags: base[13],
            window: u16be(&base[14..]),
            mss,
            scale,
            data: &tcp[header..],
        })
    }

    pub fn has(&self, flag: u8) -> bool {
        self.flags & flag != 0
    }
    pub fn len(&self) -> u32 {
        self.data.len() as u32 + u32::from(self.has(FIN)) + u32::from(self.has(SYN))
    }
    pub fn initial(&self) -> bool {
        self.has(SYN) && !self.has(ACK | RST | FIN)
    }
}

pub(in crate::tun) fn seed(bytes: &[u8], start: usize) -> u16 {
    seed_for_len(bytes, bytes.len() - start)
}

fn seed_for_len(bytes: &[u8], tcp_len: usize) -> u16 {
    let addresses = if bytes[0] >> 4 == 4 {
        &bytes[12..20]
    } else {
        &bytes[8..40]
    };
    let mut sum = tcp_len as u32 + 6;
    for word in addresses.chunks_exact(2) {
        sum += u32::from(u16be(word));
    }
    sum = (sum >> 16) + (sum & 0xffff);
    ((sum >> 16) + (sum & 0xffff)) as u16
}

/// Synchronous scatter output. On backpressure the stack makes an owned
/// copy and retries after releasing the queue lock.
pub(in crate::tun) trait SegmentWriter: Sync {
    fn try_write(&self, header: &[u8], left: &[u8], right: &[u8]) -> std::io::Result<()>;
    fn try_write_gso(&self, _: &[u8], _: &[u8], _: &[u8], _: u16) -> std::io::Result<()> {
        Err(std::io::ErrorKind::Unsupported.into())
    }
}

/// A single reusable transmit buffer per interface. Only the data portion of an
/// unacknowledged segment is retained by the connection.
#[derive(Default)]
pub(in crate::tun) struct Output<'a> {
    pub writer: Option<&'a dyn SegmentWriter>,
    pub bytes: Vec<u8>,
    pub gso: Option<u16>,
}

impl Output<'_> {
    pub fn clear(&mut self) {
        self.bytes.clear();
        self.gso = None;
    }
    pub(super) fn reset(&mut self, s: &Segment<'_>) {
        if s.has(RST) {
            return;
        }
        if s.has(ACK) {
            self.empty(s.key, s.ack, 0, RST);
        } else {
            self.empty(s.key, 0, s.seq.wrapping_add(s.len()), RST | ACK);
        }
    }
    pub(super) fn empty(&mut self, k: Key, seq: u32, ack: u32, flags: u8) {
        self.begin(k, seq, ack, flags, 0);
        self.finish(k, None);
    }
    pub(super) fn begin(&mut self, k: Key, seq: u32, ack: u32, flags: u8, window: u16) {
        self.clear();
        let h = k.ip_len();
        self.bytes.resize(h + 20, 0);
        let b = &mut self.bytes;
        match (k.target.ip(), k.app.ip()) {
            (IpAddr::V4(s), IpAddr::V4(d)) => {
                b[0] = 0x45;
                b[6] = 0x40; // DF, retransmit with a smaller MSS after a valid PTB.
                b[8] = 64;
                b[9] = 6;
                b[12..16].copy_from_slice(&s.octets());
                b[16..20].copy_from_slice(&d.octets());
            }
            (IpAddr::V6(s), IpAddr::V6(d)) => {
                b[0] = 0x60;
                b[6] = 6;
                b[7] = 64;
                b[8..24].copy_from_slice(&s.octets());
                b[24..40].copy_from_slice(&d.octets());
            }
            _ => unreachable!("both endpoints come from the same IP header"),
        }
        let tcp = &mut b[h..];
        tcp[..2].copy_from_slice(&k.target.port().to_be_bytes());
        tcp[2..4].copy_from_slice(&k.app.port().to_be_bytes());
        tcp[4..8].copy_from_slice(&seq.to_be_bytes());
        tcp[8..12].copy_from_slice(&ack.to_be_bytes());
        tcp[12] = 5 << 4;
        tcp[13] = flags;
        tcp[14..16].copy_from_slice(&window.to_be_bytes());
    }
    pub(super) fn syn_options(&mut self, k: Key, mtu: usize, scale: Option<u8>) {
        self.bytes.extend_from_slice(&[2, 4]);
        self.bytes
            .extend_from_slice(&(k.mss(mtu) as u16).to_be_bytes());
        if let Some(scale) = scale {
            self.bytes.extend_from_slice(&[1, 3, 3, scale]);
        }
        self.bytes[k.ip_len() + 12] = ((self.bytes.len() - k.ip_len()) as u8 / 4) << 4;
    }
    pub(super) fn data(&mut self, k: Key, left: &[u8], right: &[u8], gso: Option<u16>) {
        if let Some(writer) = self.writer
            && !left.is_empty()
        {
            let h = k.ip_len();
            let total = self.bytes.len() + left.len() + right.len();
            if h == 20 {
                self.bytes[2..4].copy_from_slice(&(total as u16).to_be_bytes());
                ip::update_v4_checksum(&mut self.bytes);
            } else {
                self.bytes[4..6].copy_from_slice(&((total - h) as u16).to_be_bytes());
            }
            let checksum = if gso.is_some() {
                seed_for_len(&self.bytes, total - h)
            } else {
                ip::transport_parts(k.target.ip(), k.app.ip(), 6, &self.bytes[h..], left, right)
            };
            self.bytes[h + 16..h + 18].copy_from_slice(&checksum.to_be_bytes());
            // A successful submission is final. Any failure before reservation
            // falls through to the ordinary device path, which handles retries
            // or propagates a persistent error.
            let sent = match gso {
                Some(mss) => writer.try_write_gso(&self.bytes, left, right, mss),
                None => writer.try_write(&self.bytes, left, right),
            };
            if sent.is_ok() {
                self.bytes.clear();
            } else {
                self.bytes.extend_from_slice(left);
                self.bytes.extend_from_slice(right);
                self.gso = gso;
            }
            return;
        }
        self.bytes.extend_from_slice(left);
        self.bytes.extend_from_slice(right);
        self.finish(k, gso);
    }

    pub(super) fn finish(&mut self, k: Key, gso: Option<u16>) {
        let h = k.ip_len();
        let n = self.bytes.len() - h;
        if h == 20 {
            ip::finish_v4(&mut self.bytes);
        } else {
            self.bytes[4..6].copy_from_slice(&(n as u16).to_be_bytes());
        }
        let checksum = if gso.is_some() {
            seed(&self.bytes, h)
        } else {
            ip::transport_sum(k.target.ip(), k.app.ip(), 6, &self.bytes[h..])
        };
        self.bytes[h + 16..h + 18].copy_from_slice(&checksum.to_be_bytes());
        self.gso = gso;
    }
}
