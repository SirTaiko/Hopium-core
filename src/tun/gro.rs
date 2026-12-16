use super::{Received, ip};
use std::{
    io::{self, IoSlice, IoSliceMut},
    os::fd::AsRawFd,
};
use tun_rs::{
    AsyncDevice, DeviceBuilder, VIRTIO_NET_HDR_GSO_TCPV4, VIRTIO_NET_HDR_GSO_TCPV6,
    VIRTIO_NET_HDR_LEN, VirtioNetHdr,
};

// Linux uapi/linux/virtio_net.h. tun-rs exposes the TCP types only.
const VIRTIO_NET_HDR_F_NEEDS_CSUM: u8 = 1;
const VIRTIO_NET_HDR_GSO_NONE: u8 = 0;
const VIRTIO_NET_HDR_GSO_ECN: u8 = 0x80;

const HEADER: [u8; VIRTIO_NET_HDR_LEN] = [0; VIRTIO_NET_HDR_LEN];

pub(super) fn open(name: &str) -> io::Result<Option<AsyncDevice>> {
    // Let Linux allocate an unused name first. Asking tun-rs for the final
    // name could attach to an interface owned by another process.
    let device = match DeviceBuilder::new()
        .enable(false)
        .offload(true)
        .build_async()
    {
        Ok(device) => device,
        Err(e) if unsupported(&e) => return Ok(None),
        Err(e) => return Err(e),
    };
    // tun-rs also tries to enable UDP segmentation. Keep UDP datagrams
    // independent and allow only TCP segmentation and partial checksums.
    let flags = libc::TUN_F_CSUM | libc::TUN_F_TSO4 | libc::TUN_F_TSO6;
    if unsafe {
        libc::ioctl(
            device.as_raw_fd(),
            libc::TUNSETOFFLOAD,
            flags as libc::c_ulong,
        )
    } < 0
    {
        let e = io::Error::last_os_error();
        return if unsupported(&e) { Ok(None) } else { Err(e) };
    }
    if !name.is_empty() && device.name()? != name {
        device.set_name(name)?;
    }
    Ok(Some(device))
}

fn unsupported(e: &io::Error) -> bool {
    matches!(
        e.raw_os_error(),
        Some(libc::EINVAL | libc::ENOTTY | libc::EOPNOTSUPP | libc::ENOSYS)
    )
}

pub(super) async fn recv(device: &AsyncDevice, buf: &mut [u8]) -> io::Result<Received> {
    let mut hdr = HEADER;
    let len = device
        .recv_vectored(&mut [IoSliceMut::new(&mut hdr), IoSliceMut::new(buf)])
        .await?;
    decode(len, &hdr, buf)
}

pub(super) fn try_recv(device: &AsyncDevice, buf: &mut [u8]) -> io::Result<Received> {
    let mut hdr = HEADER;
    let len = device.try_recv_vectored(&mut [IoSliceMut::new(&mut hdr), IoSliceMut::new(buf)])?;
    decode(len, &hdr, buf)
}

fn decode(len: usize, hdr: &[u8; VIRTIO_NET_HDR_LEN], buf: &mut [u8]) -> io::Result<Received> {
    // A bad frame must not bring down the device or be reinterpreted as plain IP.
    let header = VirtioNetHdr::decode(hdr)?;
    Ok(len
        .checked_sub(hdr.len())
        .and_then(|n| buf.get_mut(..n))
        .and_then(|packet| prepare(packet, header))
        .unwrap_or_else(|| Received::plain(0)))
}

pub(super) struct TcpGso(VirtioNetHdr);

fn prepare(packet: &mut [u8], mut hdr: VirtioNetHdr) -> Option<Received> {
    let mut frame = Received::plain(packet.len());
    if hdr.flags & VIRTIO_NET_HDR_F_NEEDS_CSUM == 0 && hdr.gso_type == VIRTIO_NET_HDR_GSO_NONE {
        return Some(frame);
    }
    let ip = ip::Ip::parse(packet, false)?;
    // Offload completion only modifies the transport checksum. Reuse
    // this validated IP header until the packet is reassembled or replaced.
    frame.parsed = Some(ip);
    let start = ip.header;
    if ip
        .fragment
        .is_some_and(|f| f.offset != 0 || f.more || hdr.gso_type != VIRTIO_NET_HDR_GSO_NONE)
    {
        return None;
    }
    if hdr.flags & VIRTIO_NET_HDR_F_NEEDS_CSUM != 0 {
        // Linux supplies the pseudo-header seed in the checksum field. Complete
        // the sum before the normal TCP/UDP/ICMP checksum validation.
        let offset = match ip.protocol {
            6 => 16,
            17 => 6,
            1 | 58 => 2,
            _ => return None,
        };
        if usize::from(hdr.csum_start) != start || usize::from(hdr.csum_offset) != offset {
            return None;
        }
        if hdr.gso_type == VIRTIO_NET_HDR_GSO_NONE {
            finish_checksum(packet, start, offset, ip.protocol == 17)?;
        }
    }
    if hdr.gso_type != VIRTIO_NET_HDR_GSO_NONE {
        let kind = if ip.src.is_ipv4() {
            VIRTIO_NET_HDR_GSO_TCPV4
        } else {
            VIRTIO_NET_HDR_GSO_TCPV6
        };
        if ip.protocol != 6 || hdr.gso_type & !VIRTIO_NET_HDR_GSO_ECN != kind || hdr.gso_size == 0 {
            return None;
        }
        // hdr_len can include payload from the linear portion of the skb.
        let tcp = etherparse::TcpSlice::from_slice(&packet[start..]).ok()?;
        if tcp.syn() || tcp.rst() || tcp.payload().is_empty() {
            return None;
        }
        hdr.hdr_len = (packet.len() - tcp.payload().len()).try_into().ok()?;
        // A single segment follows the ordinary path, including MTU checks.
        if tcp.payload().len() <= usize::from(hdr.gso_size) {
            if hdr.flags & VIRTIO_NET_HDR_F_NEEDS_CSUM != 0 {
                finish_checksum(packet, start, 16, false)?;
            }
            return Some(frame);
        }
        hdr.csum_start = start.try_into().ok()?;
        hdr.csum_offset = 16;
        frame.gso = Some(TcpGso(hdr));
    }
    Some(frame)
}

fn finish_checksum(packet: &mut [u8], start: usize, offset: usize, udp: bool) -> Option<()> {
    let sum = ip::checksum(&packet[start..]);
    let sum = if sum == 0 && udp { u16::MAX } else { sum };
    packet
        .get_mut(start + offset..start + offset + 2)?
        .copy_from_slice(&sum.to_be_bytes());
    Some(())
}

impl TcpGso {
    pub(super) fn partial_start(&self) -> Option<usize> {
        (self.0.flags & VIRTIO_NET_HDR_F_NEEDS_CSUM != 0).then_some(usize::from(self.0.csum_start))
    }

    // The device may still hold frames queued before a live MTU reduction.
    // If even the headers no longer fit, use the regular IP/Packet Too Big path.
    pub(super) fn fit_mtu(mut self, packet: &mut [u8], mtu: usize) -> Option<Self> {
        let room = mtu.saturating_sub(usize::from(self.0.hdr_len));
        if room == 0 {
            if let Some(start) = self.partial_start() {
                finish_checksum(packet, start, 16, false)?;
            }
            return None;
        }
        self.0.gso_size = usize::from(self.0.gso_size).min(room) as u16;
        Some(self)
    }

    fn encode(self, packet: &mut [u8]) -> io::Result<[u8; VIRTIO_NET_HDR_LEN]> {
        let mut hdr = self.0;
        // A full-checksum GSO frame still goes through normal TCP verification.
        // Partial frames already have the new seed from the tuple rewrite.
        if self.partial_start().is_none() {
            let start = usize::from(hdr.csum_start);
            let seed = super::tcp::seed(packet, start);
            packet[start + 16..start + 18].copy_from_slice(&seed.to_be_bytes());
        }
        hdr.flags = VIRTIO_NET_HDR_F_NEEDS_CSUM;
        let mut bytes = HEADER;
        hdr.encode(&mut bytes)?;
        Ok(bytes)
    }

    pub(super) async fn send(self, device: &AsyncDevice, packet: &mut [u8]) -> io::Result<()> {
        let hdr = self.encode(packet)?;
        write_frame(device, &hdr, packet).await
    }
}

pub(super) async fn send(device: &AsyncDevice, packet: &[u8]) -> io::Result<()> {
    write_frame(device, &HEADER, packet).await
}

async fn write_frame(
    device: &AsyncDevice,
    hdr: &[u8; VIRTIO_NET_HDR_LEN],
    packet: &[u8],
) -> io::Result<()> {
    let len = device
        .send_vectored(&[IoSlice::new(hdr), IoSlice::new(packet)])
        .await?;
    if len != HEADER.len() + packet.len() {
        return Err(io::ErrorKind::WriteZero.into());
    }
    Ok(())
}

fn tcp_gso(v4: bool, mss: u16) -> TcpGso {
    let start = if v4 { 20 } else { 40 };
    TcpGso(VirtioNetHdr {
        flags: VIRTIO_NET_HDR_F_NEEDS_CSUM,
        gso_type: if v4 {
            VIRTIO_NET_HDR_GSO_TCPV4
        } else {
            VIRTIO_NET_HDR_GSO_TCPV6
        },
        hdr_len: start + 20,
        gso_size: mss,
        csum_start: start,
        csum_offset: 16,
    })
}

pub(super) async fn send_tcp(device: &AsyncDevice, packet: &mut [u8], mss: u16) -> io::Result<()> {
    tcp_gso(packet[0] >> 4 == 4, mss).send(device, packet).await
}

// Only installed for a TUN with negotiated virtio headers. The ring is
// borrowed for a single non-blocking writev, never across an await.
impl super::tcp::SegmentWriter for AsyncDevice {
    fn try_write(&self, header: &[u8], left: &[u8], right: &[u8]) -> io::Result<()> {
        try_segment(self, &HEADER, header, left, right)
    }

    fn try_write_gso(&self, header: &[u8], left: &[u8], right: &[u8], mss: u16) -> io::Result<()> {
        let mut hdr = HEADER;
        tcp_gso(header[0] >> 4 == 4, mss).0.encode(&mut hdr)?;
        try_segment(self, &hdr, header, left, right)
    }
}

fn try_segment(
    device: &AsyncDevice,
    virtio: &[u8],
    header: &[u8],
    left: &[u8],
    right: &[u8],
) -> io::Result<()> {
    let bufs = [
        IoSlice::new(virtio),
        IoSlice::new(header),
        IoSlice::new(left),
        IoSlice::new(right),
    ];
    let count = if right.is_empty() { 3 } else { 4 };
    let n = device.try_send_vectored(&bufs[..count])?;
    if n != virtio.len() + header.len() + left.len() + right.len() {
        return Err(io::ErrorKind::WriteZero.into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::IpAddr;

    fn tcp(v6: bool) -> (Vec<u8>, VirtioNetHdr) {
        let (src, dst, kind) = if v6 {
            ("fd00::1", "fd00::2", VIRTIO_NET_HDR_GSO_TCPV6)
        } else {
            ("192.0.2.1", "192.0.2.2", VIRTIO_NET_HDR_GSO_TCPV4)
        };
        let mut segment = vec![0x5a; 4097 + 20];
        segment[..20].fill(0);
        segment[..4].copy_from_slice(&[0x1f, 0x90, 1, 0xbb]);
        segment[12] = 5 << 4;
        segment[13] = 0x10;
        let src: IpAddr = src.parse().unwrap();
        let dst = dst.parse().unwrap();
        let seed = !ip::transport_sum(src, dst, 6, &vec![0; segment.len()]);
        segment[16..18].copy_from_slice(&seed.to_be_bytes());
        let packet = ip::base_packet(src, dst, 6, &segment);
        (
            packet,
            VirtioNetHdr {
                flags: VIRTIO_NET_HDR_F_NEEDS_CSUM,
                gso_type: kind,
                hdr_len: 512, // Linux may report more than just the headers.
                gso_size: if v6 { 1440 } else { 1460 },
                csum_start: if v6 { 40 } else { 20 },
                csum_offset: 16,
            },
        )
    }

    #[test]
    fn gso_survives_translation_and_mtu_decrease() {
        for v6 in [false, true] {
            let (mut original, hdr) = tcp(v6);
            let start = usize::from(hdr.csum_start);
            // Simulate a full checksum on input: encode must still convert
            // translated addresses to a partial sum for the output segments.
            finish_checksum(&mut original, start, 16, false).unwrap();
            let frame = prepare(&mut original, VirtioNetHdr { flags: 0, ..hdr }).unwrap();
            let ip = ip::Ip::parse(&original, false).unwrap();
            assert_eq!(ip::transport_sum(ip.src, ip.dst, 6, &original[start..]), 0);
            let new_src = if v6 { "fd00::4" } else { "192.0.2.4" };
            let new_src = new_src.parse().unwrap();
            let mut packet = ip::base_packet(new_src, ip.dst, 6, &original[start..]);
            packet[start..start + 2].copy_from_slice(&1234u16.to_be_bytes());
            let bytes = frame
                .gso
                .unwrap()
                .fit_mtu(&mut packet, 1400)
                .unwrap()
                .encode(&mut packet)
                .unwrap();
            let out = VirtioNetHdr::decode(&bytes).unwrap();
            assert_eq!(usize::from(out.hdr_len), start + 20);
            assert_eq!(out.hdr_len + out.gso_size, 1400);
            assert_eq!(out.gso_type, hdr.gso_type);
            let mut check = packet.clone();
            let gso = prepare(&mut check, out).unwrap().gso.unwrap();
            assert_eq!(gso.partial_start(), Some(start));
            finish_checksum(&mut check, start, 16, false).unwrap();
            assert_eq!(ip::transport_sum(new_src, ip.dst, 6, &check[start..]), 0);
            let mut packets = vec![vec![0; 1400]; 4];
            let mut sizes = [0; 4];
            let count =
                tun_rs::gso_split(&mut packet, out, &mut packets, &mut sizes, 0, v6).unwrap();
            assert_eq!(count, 4);
            let mut payload = Vec::new();
            for (p, n) in packets.iter().zip(sizes) {
                let p = &p[..n];
                let parsed = ip::Ip::parse(p, false).unwrap();
                assert_eq!(ip::transport_sum(parsed.src, parsed.dst, 6, &p[start..]), 0);
                payload.extend_from_slice(&p[start + 20..]);
            }
            assert_eq!(payload, original[start + 20..]);
        }
    }

    #[test]
    fn single_segment_and_mtu_fallback_complete_partial_sums() {
        for v6 in [false, true] {
            for single in [false, true] {
                let (mut packet, mut hdr) = tcp(v6);
                if single {
                    hdr.gso_size = 5000;
                }
                let ip = ip::Ip::parse(&packet, false).unwrap();
                let frame = prepare(&mut packet, hdr).unwrap();
                if single {
                    assert!(frame.gso.is_none());
                } else {
                    let gso = frame.gso.unwrap();
                    assert_eq!(gso.partial_start(), Some(ip.header));
                    assert!(gso.fit_mtu(&mut packet, ip.header + 20).is_none());
                }
                assert_eq!(
                    ip::transport_sum(ip.src, ip.dst, 6, &packet[ip.header..]),
                    0
                );
            }
        }
    }

    #[test]
    fn offload_rejects_bad_metadata_and_preserves_wire_checksums() {
        let (packet, hdr) = tcp(false);
        for bad in [
            VirtioNetHdr {
                gso_type: VIRTIO_NET_HDR_GSO_TCPV6,
                ..hdr
            },
            VirtioNetHdr { gso_size: 0, ..hdr },
            VirtioNetHdr {
                csum_offset: 14,
                ..hdr
            },
            VirtioNetHdr {
                csum_start: 40,
                ..hdr
            },
        ] {
            assert!(prepare(&mut packet.clone(), bad).is_none());
        }
        assert!(
            prepare(&mut packet.clone(), hdr)
                .unwrap()
                .gso
                .unwrap()
                .fit_mtu(&mut packet.clone(), 40)
                .is_none()
        );
        assert_eq!(decode(1, &HEADER, &mut []).unwrap().len, 0);
        let mut wire = packet.clone();
        let frame = prepare(&mut wire, VirtioNetHdr::default()).unwrap();
        assert!(frame.gso.is_none());
        assert_eq!(wire, packet);
    }

    #[test]
    fn partial_udp_maps_checksum_zero_to_all_ones() {
        let src = "fd00::1".parse().unwrap();
        let dst = "fd00::2".parse().unwrap();
        let mut data = [0, 1, 0, 2, 0, 10, 0, 0, 0, 0];
        let payload = ip::transport_sum(src, dst, 17, &data);
        data[8..].copy_from_slice(&payload.to_be_bytes());
        let seed = !ip::transport_sum(src, dst, 17, &[0; 10]);
        data[6..8].copy_from_slice(&seed.to_be_bytes());
        let mut packet = ip::base_packet(src, dst, 17, &data);
        let hdr = VirtioNetHdr {
            flags: VIRTIO_NET_HDR_F_NEEDS_CSUM,
            csum_start: 40,
            csum_offset: 6,
            ..Default::default()
        };
        assert!(prepare(&mut packet, hdr).unwrap().gso.is_none());
        assert_eq!(&packet[46..48], &[255, 255]);
        assert!(ip::Ip::parse(&packet, false).unwrap().udp_valid(&packet));

        let mut atomic = ip::base_packet(
            src,
            dst,
            44,
            &[&[17, 0, 0, 0, 0, 0, 0, 1][..], &data].concat(),
        );
        let meta = VirtioNetHdr {
            csum_start: 48,
            ..hdr
        };
        assert!(prepare(&mut atomic, meta).unwrap().gso.is_none());
        assert_eq!(atomic[48..], packet[40..]);
    }
}
