use etherparse::{IpSlice, Ipv4HeaderSlice, TcpSlice, ip_number};
use std::net::{IpAddr, SocketAddr};

#[derive(Clone, Copy, Hash, PartialEq, Eq, Debug)]
pub(super) struct Tuple {
    pub source: SocketAddr,
    pub destination: SocketAddr,
}

#[derive(Debug, Clone, Copy)]
pub(super) enum DropReason {
    Malformed,
    Fragment,
    Unsupported,
    IpChecksum,
    TcpChecksum,
    Mapping,
}
pub(super) enum Frame {
    Tcp(Segment),
    Udp,
    Drop(DropReason),
}

pub(super) struct Segment {
    pub tuple: Tuple,
    pub initial: bool,
    pub sequence: u32,
    pub ip_negative_zero: bool,
    pub tcp_negative_zero: bool,
    offset: usize,
    #[cfg(target_os = "linux")]
    partial: bool,
}

// A source route or mobile home-address option can replace an address in the TCP
// pseudoheader. Preserve ordinary option bytes, and reject those alternate endpoints.
pub(crate) fn safe_v4_options(mut bytes: &[u8]) -> bool {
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

pub(crate) fn safe_v6_options(mut bytes: &[u8]) -> bool {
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

/// The Internet checksum is verified by adding the field back to the sum.
/// If the folded header sum is 0xffff, both 0x0000 and 0xffff verify (RFC 1071).
fn checksum_valid(computed: u16, wire: u16) -> bool {
    wire == computed || (computed == 0 && wire == u16::MAX)
}

// CHECKSUM_PARTIAL carries the uncomplemented TCP pseudo-header sum.
// TCP length excludes any IPv6 extension headers preceding the TCP header.
#[cfg(target_os = "linux")]
pub(crate) fn tcp_seed(bytes: &[u8], start: usize) -> u16 {
    let addresses = if bytes[0] >> 4 == 4 {
        &bytes[12..20]
    } else {
        &bytes[8..40]
    };
    tun_rs::checksum(addresses, (bytes.len() - start) as u64 + 6)
}

pub(super) enum TcpChecksum {
    Full,
    #[cfg(target_os = "linux")]
    Partial(usize),
}

impl Frame {
    pub fn parse(bytes: &[u8]) -> Self {
        Self::parse_tcp(bytes, TcpChecksum::Full)
    }

    pub(super) fn parse_tcp(bytes: &[u8], checksum_mode: TcpChecksum) -> Self {
        let Ok(ip) = IpSlice::from_slice(bytes) else {
            return Self::Drop(DropReason::Malformed);
        };
        if ip.is_fragmenting_payload() {
            return Self::Drop(DropReason::Fragment);
        }
        let payload = ip.payload();
        if payload.ip_number == ip_number::UDP {
            return Self::Udp;
        }
        if payload.ip_number != ip_number::TCP {
            return Self::Drop(DropReason::Unsupported);
        }
        // The TUN reads exactly one L3 packet. Reject trailing/truncated data and
        // source routing, authentication, or extensions with alternate pseudoheaders.
        let mut ip_negative_zero = false;
        let valid = match &ip {
            IpSlice::Ipv4(v) => {
                let computed = v.header().to_header().calc_header_checksum();
                let wire = v.header().header_checksum();
                if !checksum_valid(computed, wire) {
                    return Self::Drop(DropReason::IpChecksum);
                }
                ip_negative_zero = computed != wire;
                usize::from(v.header().total_len()) == bytes.len()
                    && safe_v4_options(v.header().options())
                    && v.extensions().is_empty()
            }
            IpSlice::Ipv6(v) => {
                40 + usize::from(v.header().payload_length()) == bytes.len()
                    && v.extensions().clone().into_iter().all(|ext| match ext {
                        etherparse::Ipv6ExtensionSlice::Fragment(_) => true, // atomic only, checked above
                        etherparse::Ipv6ExtensionSlice::HopByHop(h)
                        | etherparse::Ipv6ExtensionSlice::DestinationOptions(h) => {
                            safe_v6_options(h.payload())
                        }
                        _ => false,
                    })
            }
        };
        if !valid {
            return Self::Drop(DropReason::Malformed);
        }
        let Ok(tcp) = TcpSlice::from_slice(payload.payload) else {
            return Self::Drop(DropReason::Malformed);
        };
        let offset = bytes.len() - payload.payload.len();
        let tcp_negative_zero = match checksum_mode {
            #[cfg(target_os = "linux")]
            TcpChecksum::Partial(start) => {
                if start != offset {
                    return Self::Drop(DropReason::Malformed);
                }
                let seed = tcp_seed(bytes, start);
                if seed != tcp.checksum() && !(seed == u16::MAX && tcp.checksum() == 0) {
                    return Self::Drop(DropReason::TcpChecksum);
                }
                false
            }
            TcpChecksum::Full => {
                let checksum = match &ip {
                    IpSlice::Ipv4(v) => tcp
                        .calc_checksum_ipv4(v.header().source(), v.header().destination())
                        .ok(),
                    IpSlice::Ipv6(v) => tcp
                        .calc_checksum_ipv6(v.header().source(), v.header().destination())
                        .ok(),
                };
                let Some(expected) = checksum else {
                    return Self::Drop(DropReason::Malformed);
                };
                if !checksum_valid(expected, tcp.checksum()) {
                    return Self::Drop(DropReason::TcpChecksum);
                }
                expected != tcp.checksum()
            }
        };
        let source = SocketAddr::new(ip.source_addr(), tcp.source_port());
        let destination = SocketAddr::new(ip.destination_addr(), tcp.destination_port());
        if [source, destination].iter().any(|a| {
            a.port() == 0
                || a.ip().is_unspecified()
                || a.ip().is_multicast()
                || matches!(a.ip(), IpAddr::V4(v) if v.is_broadcast())
        }) {
            return Self::Drop(DropReason::Malformed);
        }
        Self::Tcp(Segment {
            tuple: Tuple {
                source,
                destination,
            },
            sequence: tcp.sequence_number(),
            ip_negative_zero,
            tcp_negative_zero,
            #[cfg(target_os = "linux")]
            partial: matches!(checksum_mode, TcpChecksum::Partial(_)),
            initial: tcp.syn() && !tcp.ack() && !tcp.rst() && !tcp.fin(),
            offset,
        })
    }
}

impl Segment {
    pub fn rewrite(&self, bytes: &mut [u8], tuple: Tuple) -> bool {
        let (src, dst) = (tuple.source, tuple.destination);
        bytes[self.offset..self.offset + 2].copy_from_slice(&src.port().to_be_bytes());
        bytes[self.offset + 2..self.offset + 4].copy_from_slice(&dst.port().to_be_bytes());
        match (src.ip(), dst.ip()) {
            (IpAddr::V4(src), IpAddr::V4(dst)) => {
                bytes[12..16].copy_from_slice(&src.octets());
                bytes[16..20].copy_from_slice(&dst.octets());
                let Ok(ip) = Ipv4HeaderSlice::from_slice(bytes) else {
                    return false;
                };
                let checksum = ip.to_header().calc_header_checksum();
                bytes[10..12].copy_from_slice(&checksum.to_be_bytes());
            }
            (IpAddr::V6(src), IpAddr::V6(dst)) => {
                bytes[8..24].copy_from_slice(&src.octets());
                bytes[24..40].copy_from_slice(&dst.octets());
            }
            _ => return false,
        }
        #[cfg(target_os = "linux")]
        if self.partial {
            let seed = tcp_seed(bytes, self.offset);
            bytes[self.offset + 16..self.offset + 18].copy_from_slice(&seed.to_be_bytes());
            return true;
        }
        let Ok(tcp) = TcpSlice::from_slice(&bytes[self.offset..]) else {
            return false;
        };
        let checksum = match (src.ip(), dst.ip()) {
            (IpAddr::V4(src), IpAddr::V4(dst)) => {
                tcp.calc_checksum_ipv4(src.octets(), dst.octets()).ok()
            }
            (IpAddr::V6(src), IpAddr::V6(dst)) => {
                tcp.calc_checksum_ipv6(src.octets(), dst.octets()).ok()
            }
            _ => return false,
        };
        let Some(checksum) = checksum else {
            return false;
        };
        let wire = if checksum == 0 { u16::MAX } else { checksum };
        bytes[self.offset + 16..self.offset + 18].copy_from_slice(&wire.to_be_bytes());
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use etherparse::PacketBuilder;

    fn ipv4() -> Vec<u8> {
        let mut bytes = Vec::new();
        PacketBuilder::ipv4([192, 0, 2, 1], [198, 51, 100, 10], 64)
            .tcp(33001, 443, 77, 65000)
            .syn()
            .write(&mut bytes, b"odd")
            .unwrap();
        bytes
    }
    fn ipv6() -> Vec<u8> {
        let mut bytes = Vec::new();
        PacketBuilder::ipv6(
            "fd00:ab::1".parse::<std::net::Ipv6Addr>().unwrap().octets(),
            "2001:db8:14::10"
                .parse::<std::net::Ipv6Addr>()
                .unwrap()
                .octets(),
            64,
        )
        .tcp(33001, 443, 77, 65000)
        .syn()
        .write(&mut bytes, b"odd")
        .unwrap();
        bytes
    }

    fn set_v4_checksum(buf: &mut [u8]) {
        let sum = Ipv4HeaderSlice::from_slice(buf)
            .unwrap()
            .to_header()
            .calc_header_checksum();
        buf[10..12].copy_from_slice(&sum.to_be_bytes());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn gso_checks_seed_and_transport_offset_before_nat() {
        let mut v6 = ipv6();
        v6.splice(40..40, [6, 0, 1, 4, 0, 0, 0, 0]); // Hop-by-hop padding
        v6[6] = 0;
        let payload = (v6.len() - 40) as u16;
        v6[4..6].copy_from_slice(&payload.to_be_bytes());
        for (mut packet, start, source, destination) in [
            (ipv4(), 20, "192.0.2.2:50100", "192.0.2.1:61000"),
            (v6, 48, "[fd00:ab::2]:50100", "[fd00:ab::1]:61000"),
        ] {
            let at = start + 16;
            let seed = tcp_seed(&packet, start);
            packet[at..at + 2].copy_from_slice(&seed.to_be_bytes());
            assert!(matches!(
                Frame::parse(&packet),
                Frame::Drop(DropReason::TcpChecksum)
            ));
            assert!(matches!(
                Frame::parse_tcp(&packet, TcpChecksum::Partial(start - 1)),
                Frame::Drop(DropReason::Malformed)
            ));
            packet[at] ^= 1;
            assert!(matches!(
                Frame::parse_tcp(&packet, TcpChecksum::Partial(start)),
                Frame::Drop(DropReason::TcpChecksum)
            ));
            packet[at] ^= 1;
            let Frame::Tcp(seg) = Frame::parse_tcp(&packet, TcpChecksum::Partial(start)) else {
                panic!("valid seed");
            };
            let tuple = Tuple {
                source: source.parse().unwrap(),
                destination: destination.parse().unwrap(),
            };
            assert!(seg.rewrite(&mut packet, tuple));
            let completed = !tun_rs::checksum(&packet[start..], 0);
            packet[at..at + 2].copy_from_slice(&completed.to_be_bytes());
            let Frame::Tcp(translated) = Frame::parse(&packet) else {
                panic!("invalid translated checksum");
            };
            assert_eq!(translated.tuple, tuple);
        }
    }

    #[test]
    fn checksums_and_options_survive_tuple_rewrite() {
        let mut v4 = ipv4();
        v4.splice(20..20, [1, 1, 1, 0]);
        v4[0] = 0x46;
        let size = v4.len() as u16;
        v4[2..4].copy_from_slice(&size.to_be_bytes());
        set_v4_checksum(&mut v4);
        let mut v6 = ipv6();
        v6.splice(40..40, [6, 0, 1, 4, 0, 0, 0, 0]); // Hop-by-Hop, PadN, TCP
        v6[6] = 0;
        let payload = (v6.len() - 40) as u16;
        v6[4..6].copy_from_slice(&payload.to_be_bytes());
        for (mut packet, source, destination) in [
            (v4, "192.0.2.2:50000", "192.0.2.1:61000"),
            (v6, "[fd00:ab::2]:50000", "[fd00:ab::1]:61000"),
        ] {
            let Frame::Tcp(segment) = Frame::parse(&packet) else {
                panic!("expected a valid segment")
            };
            let tuple = Tuple {
                source: source.parse().unwrap(),
                destination: destination.parse().unwrap(),
            };
            assert!(segment.rewrite(&mut packet, tuple));
            let Frame::Tcp(translated) = Frame::parse(&packet) else {
                panic!("checksum after NAT")
            };
            assert_eq!(translated.tuple, tuple);
            assert!(translated.initial);
            assert_eq!(translated.sequence, 77);
            assert!(packet.ends_with(b"odd"));
        }
    }

    #[test]
    fn both_encodings_of_zero_verify_without_accepting_other_values() {
        let source = [192, 0, 2, 1];
        let destination = [198, 51, 100, 10];
        let mut packet = Vec::new();
        PacketBuilder::ipv4(source, destination, 64)
            .tcp(33001, 443, 77, 65000)
            .syn()
            .write(&mut packet, &[0; 2])
            .unwrap();
        // Tune a payload word and the IPv4 identification independently to make
        // both canonical checksums zero.
        let sum = TcpSlice::from_slice(&packet[20..])
            .unwrap()
            .calc_checksum_ipv4(source, destination)
            .unwrap();
        packet[40..42].copy_from_slice(&sum.to_be_bytes());
        packet[4..6].fill(0);
        let sum = Ipv4HeaderSlice::from_slice(&packet)
            .unwrap()
            .to_header()
            .calc_header_checksum();
        packet[4..6].copy_from_slice(&sum.to_be_bytes());
        for ip in [0u16, u16::MAX] {
            for tcp in [0u16, u16::MAX] {
                packet[10..12].copy_from_slice(&ip.to_be_bytes());
                packet[36..38].copy_from_slice(&tcp.to_be_bytes());
                let Frame::Tcp(segment) = Frame::parse(&packet) else {
                    panic!("valid checksum rejected");
                };
                assert_eq!(
                    (segment.ip_negative_zero, segment.tcp_negative_zero),
                    (ip != 0, tcp != 0)
                );
                let mut rewritten = packet.clone();
                assert!(segment.rewrite(&mut rewritten, segment.tuple));
                assert_eq!(&rewritten[10..12], &[0, 0]); // canonical IPv4 checksum
                assert_eq!(&rewritten[36..38], &[0xff, 0xff]); // TCP wire encoding
            }
        }
        packet[10..12].copy_from_slice(&0xfffeu16.to_be_bytes());
        assert!(matches!(
            Frame::parse(&packet),
            Frame::Drop(DropReason::IpChecksum)
        ));
        packet[10..12].fill(0);
        packet[36..38].copy_from_slice(&0xfffeu16.to_be_bytes());
        assert!(matches!(
            Frame::parse(&packet),
            Frame::Drop(DropReason::TcpChecksum)
        ));
    }

    #[test]
    fn rejects_bad_checksums_fragments_and_inconsistent_lengths() {
        let original = ipv4();
        for n in 0..original.len() {
            assert!(matches!(Frame::parse(&original[..n]), Frame::Drop(_)));
        }
        let mut trailing = original.clone();
        trailing.push(0);
        let mut data = original.clone();
        *data.last_mut().unwrap() ^= 0x40;
        let mut header = original.clone();
        header[10] ^= 1;
        let mut fragment = original;
        fragment[6] |= 0x20;
        set_v4_checksum(&mut fragment);
        for bad in [data, header, fragment, trailing] {
            assert!(matches!(Frame::parse(&bad), Frame::Drop(_)));
        }
    }
}
