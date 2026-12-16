//! Checked L3 headers shared by fragment, UDP and ICMP processing. Quoted packets
//! may be truncated after their headers; packets from the device may not.
use etherparse::checksum::Sum16BitWords;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

#[derive(Clone, Copy)]
pub(super) struct Fragment {
    pub id: u32,
    pub offset: usize,
    pub more: bool,
    /// IPv6 only: offset of the Fragment header and of the preceding Next Header.
    pub header: usize,
    pub previous: usize,
}

#[derive(Clone, Copy)]
pub(super) struct Ip {
    pub src: IpAddr,
    pub dst: IpAddr,
    pub protocol: u8,
    pub header: usize,
    pub length: usize,
    pub fragment: Option<Fragment>,
    pub df: bool,
}

pub(super) fn u16be(b: &[u8]) -> u16 {
    u16::from_be_bytes([b[0], b[1]])
}
pub(super) fn checksum(b: &[u8]) -> u16 {
    Sum16BitWords::new().add_slice(b).ones_complement().to_be()
}
pub(super) fn transport_sum(src: IpAddr, dst: IpAddr, proto: u8, body: &[u8]) -> u16 {
    transport_parts(src, dst, proto, &[], body, &[])
}

/// Only even-length transport headers are accepted here. The circular payload
/// can wrap between the two bytes of a 16-bit checksum word.
pub(super) fn transport_parts(
    src: IpAddr,
    dst: IpAddr,
    proto: u8,
    header: &[u8],
    left: &[u8],
    right: &[u8],
) -> u16 {
    debug_assert_eq!(header.len() % 2, 0);
    let len = header.len() + left.len() + right.len();
    let mut sum = Sum16BitWords::new();
    let sum = match (src, dst) {
        (IpAddr::V4(s), IpAddr::V4(d)) => sum
            .add_4bytes(s.octets())
            .add_4bytes(d.octets())
            .add_2bytes([0, proto])
            .add_2bytes((len as u16).to_be_bytes()),
        (IpAddr::V6(s), IpAddr::V6(d)) => sum
            .add_slice(&s.octets())
            .add_slice(&d.octets())
            .add_4bytes((len as u32).to_be_bytes())
            .add_4bytes([0, 0, 0, proto]),
        _ => unreachable!("addresses in an IP packet have one family"),
    };
    let mut sum = sum.add_slice(header);
    if left.len() % 2 == 1 && !right.is_empty() {
        sum = sum
            .add_slice(&left[..left.len() - 1])
            .add_2bytes([left[left.len() - 1], right[0]])
            .add_slice(&right[1..]);
    } else {
        sum = sum.add_slice(left).add_slice(right);
    }
    sum.ones_complement().to_be()
}

pub(super) fn unicast(ip: IpAddr) -> bool {
    !ip.is_unspecified() && !ip.is_multicast() && !matches!(ip,IpAddr::V4(a) if a.is_broadcast())
}

impl Ip {
    pub fn parse(b: &[u8], quote: bool) -> Option<Self> {
        match b.first()? >> 4 {
            4 => {
                let base = b.get(..20)?;
                let len = usize::from(u16be(&base[2..4]));
                let h = usize::from(base[0] & 15) * 4;
                let flags = u16be(&base[6..8]);
                if h < 20
                    || h > len
                    || !quote && len != b.len()
                    || checksum(b.get(..h)?) != 0
                    || flags & 0x8000 != 0
                {
                    return None;
                }
                let src = Ipv4Addr::new(base[12], base[13], base[14], base[15]).into();
                let dst = Ipv4Addr::new(base[16], base[17], base[18], base[19]).into();
                let fragment = (flags & 0x3fff != 0).then(|| Fragment {
                    id: u32::from(u16be(&base[4..6])),
                    offset: usize::from(flags & 0x1fff) * 8,
                    more: flags & 0x2000 != 0,
                    header: h,
                    previous: 9,
                });
                if !safe_v4_options(&b[20..h]) || fragment.is_some() && flags & 0x4000 != 0 {
                    return None;
                }
                Some(Self {
                    src,
                    dst,
                    protocol: base[9],
                    header: h,
                    length: len,
                    fragment,
                    df: flags & 0x4000 != 0,
                })
            }
            6 => {
                let base = b.get(..40)?;
                let len = 40 + usize::from(u16be(&base[4..6]));
                if !quote && len != b.len() {
                    return None;
                }
                let src = Ipv6Addr::from(<[u8; 16]>::try_from(&base[8..24]).ok()?).into();
                let dst = Ipv6Addr::from(<[u8; 16]>::try_from(&base[24..40]).ok()?).into();
                let mut protocol = base[6];
                let mut header = 40;
                let mut previous = 6;
                let mut fragment = None;
                // Only hop-by-hop and destination options with supported semantics can
                // precede the upper layer. No alternate routing/authentication endpoints.
                for _ in 0..8 {
                    if protocol == 44 {
                        let f = b.get(header..header + 8)?;
                        if header + 8 > len
                            || f[1] != 0
                            || f[3] & 6 != 0
                            || !matches!(f[0], 6 | 17 | 58 | 60)
                        {
                            return None;
                        }
                        fragment = Some(Fragment {
                            id: u32::from_be_bytes(f[4..8].try_into().ok()?),
                            offset: usize::from(u16be(&f[2..4]) & !7),
                            more: f[3] & 1 != 0,
                            header,
                            previous,
                        });
                        header += 8;
                        protocol = f[0];
                        break;
                    }
                    if !matches!(protocol, 0 | 60) {
                        break;
                    }
                    if protocol == 0 && header != 40 {
                        return None;
                    }
                    let n = (usize::from(*b.get(header + 1)?) + 1) * 8;
                    let extension = b.get(header..header + n)?;
                    if header + n > len || !safe_v6_options(&extension[2..]) {
                        return None;
                    }
                    previous = header;
                    header += n;
                    protocol = extension[0];
                }
                if matches!(protocol, 0 | 43 | 44 | 50 | 51) || protocol == 60 && fragment.is_none()
                {
                    return None;
                }
                Some(Self {
                    src,
                    dst,
                    protocol,
                    header,
                    length: len,
                    fragment,
                    df: false,
                })
            }
            _ => None,
        }
    }

    pub fn ports(&self, b: &[u8]) -> Option<(SocketAddr, SocketAddr)> {
        if self.length < self.header + 8 || self.fragment.is_some_and(|f| f.offset != 0) {
            return None;
        }
        let h = b.get(self.header..self.header + 8)?;
        Some((
            SocketAddr::new(self.src, u16be(h)),
            SocketAddr::new(self.dst, u16be(&h[2..])),
        ))
    }

    pub fn udp_valid(&self, b: &[u8]) -> bool {
        let body = &b[self.header..];
        body.len() >= 8
            && self.fragment.is_none()
            && usize::from(u16be(&body[4..])) == body.len()
            && u16be(&body[2..]) != 0
            && (self.src.is_ipv4() && body[6..8] == [0, 0]
                || body[6..8] != [0, 0] && transport_sum(self.src, self.dst, 17, body) == 0)
    }
}

pub(super) fn finish_v4(b: &mut [u8]) {
    let len = b.len() as u16;
    b[2..4].copy_from_slice(&len.to_be_bytes());
    update_v4_checksum(b);
}
pub(super) fn update_v4_checksum(b: &mut [u8]) {
    let h = usize::from(b[0] & 15) * 4;
    b[10..12].fill(0);
    let sum = checksum(&b[..h]);
    b[10..12].copy_from_slice(&sum.to_be_bytes());
}

pub(super) fn base_packet(src: IpAddr, dst: IpAddr, proto: u8, body: &[u8]) -> Vec<u8> {
    let mut b = match (src, dst) {
        (IpAddr::V4(s), IpAddr::V4(d)) => {
            let mut b = vec![0; 20];
            b[0] = 0x45;
            b[8] = 64;
            b[9] = proto;
            b[12..16].copy_from_slice(&s.octets());
            b[16..20].copy_from_slice(&d.octets());
            b
        }
        (IpAddr::V6(s), IpAddr::V6(d)) => {
            let mut b = vec![0; 40];
            b[0] = 0x60;
            b[4..6].copy_from_slice(&(body.len() as u16).to_be_bytes());
            b[6] = proto;
            b[7] = 64;
            b[8..24].copy_from_slice(&s.octets());
            b[24..40].copy_from_slice(&d.octets());
            b
        }
        _ => unreachable!("addresses in an IP packet have one family"),
    };
    b.extend_from_slice(body);
    if src.is_ipv4() {
        finish_v4(&mut b);
    }
    b
}

pub(super) fn write_udp_packet(
    bytes: &mut Vec<u8>,
    src: SocketAddr,
    dst: SocketAddr,
    data: &[u8],
) -> Option<()> {
    use etherparse::PacketBuilder;
    let builder = match (src, dst) {
        (SocketAddr::V4(s), SocketAddr::V4(d)) if data.len() <= 65_507 => {
            PacketBuilder::ipv4(s.ip().octets(), d.ip().octets(), 64)
        }
        (SocketAddr::V6(s), SocketAddr::V6(d)) if data.len() <= 65_527 => {
            PacketBuilder::ipv6(s.ip().octets(), d.ip().octets(), 64)
        }
        _ => return None,
    }
    .udp(src.port(), dst.port());
    bytes.clear();
    bytes.reserve(builder.size(data.len()));
    builder.write(bytes, data).ok()
}

// A source route or mobile home-address option can replace an address in the TCP
// pseudoheader. Preserve ordinary option bytes, and reject those alternate endpoints.
pub(super) fn safe_v4_options(mut bytes: &[u8]) -> bool {
    while let Some((&kind, rest)) = bytes.split_first() {
        match kind {
            0 => return true,
            1 => bytes = rest,
            131 | 137 => return false,
            _ => {
                let Some(&size) = rest.first() else {
                    return false;
                };
                if size < 2 || usize::from(size) > bytes.len() {
                    return false;
                }
                bytes = &bytes[usize::from(size)..];
            }
        }
    }
    true
}

pub(super) fn safe_v6_options(mut bytes: &[u8]) -> bool {
    while let Some((&kind, rest)) = bytes.split_first() {
        if kind == 0 {
            bytes = rest;
            continue;
        }
        let Some((&length, payload)) = rest.split_first() else {
            return false;
        };
        // PadN and Router Alert do not change the transport checksum endpoints.
        if !(kind == 1 || (kind == 5 && length == 2)) || usize::from(length) > payload.len() {
            return false;
        }
        bytes = &payload[usize::from(length)..];
    }
    true
}
