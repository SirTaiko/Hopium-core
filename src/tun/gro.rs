use super::{Control, Received};
use hopium_netstack::{Checksum, RxOffload, SegmentWriter, TcpGso};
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
        .filter(|&n| n <= buf.len())
        .and_then(|len| {
            Some(Received {
                len,
                offload: offload(header)?,
            })
        })
        .unwrap_or_else(|| Received::plain(0)))
}

// This module only translates the driver ABI. The stack validates offsets,
// address families, lengths and transport checksums against the IP packet.
fn offload(hdr: VirtioNetHdr) -> Option<RxOffload> {
    let checksum = (hdr.flags & VIRTIO_NET_HDR_F_NEEDS_CSUM != 0).then_some(Checksum {
        start: hdr.csum_start,
        offset: hdr.csum_offset,
    });
    let tcp = if hdr.gso_type == VIRTIO_NET_HDR_GSO_NONE {
        None
    } else {
        let ipv6 = match hdr.gso_type & !VIRTIO_NET_HDR_GSO_ECN {
            VIRTIO_NET_HDR_GSO_TCPV4 => false,
            VIRTIO_NET_HDR_GSO_TCPV6 => true,
            _ => return None,
        };
        Some(TcpGso {
            ipv6,
            size: hdr.gso_size,
        })
    };
    Some(RxOffload { checksum, tcp })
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

pub(super) fn tcp_gso(v4: bool, mss: u16) -> VirtioNetHdr {
    let start = if v4 { 20 } else { 40 };
    VirtioNetHdr {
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
    }
}

pub(super) async fn send_tcp(device: &AsyncDevice, packet: &[u8], mss: u16) -> io::Result<()> {
    let mut hdr = HEADER;
    tcp_gso(packet[0] >> 4 == 4, mss).encode(&mut hdr)?;
    write_frame(device, &hdr, packet).await
}

// Only installed for a TUN with negotiated virtio headers. The ring is
// borrowed for a single non-blocking writev, never across an await.
impl SegmentWriter for Control {
    fn try_write(&self, header: &[u8], left: &[u8], right: &[u8]) -> io::Result<()> {
        try_segment(&self.device, &HEADER, header, left, right)
    }

    fn try_write_gso(&self, header: &[u8], left: &[u8], right: &[u8], mss: u16) -> io::Result<()> {
        let mut hdr = HEADER;
        tcp_gso(header[0] >> 4 == 4, mss).encode(&mut hdr)?;
        try_segment(&self.device, &hdr, header, left, right)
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
    #[test]
    fn virtio_header_round_trip_and_bad_frame_suppression() {
        let mut buf = [0; 4096];
        assert_eq!(decode(1, &HEADER, &mut buf).unwrap().len, 0);
        assert_eq!(
            decode(HEADER.len() + 4097, &HEADER, &mut buf).unwrap().len,
            0
        );
        assert_eq!(
            decode(HEADER.len() + 1400, &HEADER, &mut buf)
                .unwrap()
                .offload,
            RxOffload::default()
        );
        for v4 in [true, false] {
            let mut hdr = tcp_gso(v4, 1170);
            let mut bytes = HEADER;
            hdr.encode(&mut bytes).unwrap();
            let received = decode(bytes.len() + 4096, &bytes, &mut buf).unwrap();
            assert_eq!(received.len, 4096);
            assert_eq!(
                received.offload.checksum,
                Some(Checksum {
                    start: if v4 { 20 } else { 40 },
                    offset: 16
                })
            );
            assert_eq!(
                received.offload.tcp,
                Some(TcpGso {
                    ipv6: !v4,
                    size: 1170
                })
            );
            hdr.gso_type = 0x7f;
            hdr.encode(&mut bytes).unwrap();
            assert_eq!(decode(bytes.len() + 4096, &bytes, &mut buf).unwrap().len, 0);
        }
    }
}
