use std::{
    io::{self, IoSlice, IoSliceMut},
    os::fd::AsRawFd,
};
use tun_rs::{AsyncDevice, DeviceBuilder, GROTable, VIRTIO_NET_HDR_LEN};

pub(super) const BATCH_SIZE: usize = 16;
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
    // Enable virtio framing for packets we write, but ask the kernel to
    // deliver ordinary, checksummed IP packets in the other direction.
    if unsafe { libc::ioctl(device.as_raw_fd(), libc::TUNSETOFFLOAD, 0 as libc::c_ulong) } < 0 {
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

pub(super) async fn recv(device: &AsyncDevice, buf: &mut [u8]) -> io::Result<usize> {
    let mut hdr = HEADER;
    let len = device
        .recv_vectored(&mut [IoSliceMut::new(&mut hdr), IoSliceMut::new(buf)])
        .await?;
    packet_len(len, &hdr)
}

pub(super) fn try_recv(device: &AsyncDevice, buf: &mut [u8]) -> io::Result<usize> {
    let mut hdr = HEADER;
    let len = device.try_recv_vectored(&mut [IoSliceMut::new(&mut hdr), IoSliceMut::new(buf)])?;
    packet_len(len, &hdr)
}

fn packet_len(len: usize, hdr: &[u8; VIRTIO_NET_HDR_LEN]) -> io::Result<usize> {
    // Reject partial checksums or GSO in the read direction. Passing either
    // into the ordinary IP path would interpret incomplete headers as wire data.
    if len < hdr.len() || hdr[0] & 1 != 0 || hdr[1] != 0 {
        return Err(crate::wire::invalid(
            "unexpected offload metadata on TUN read",
        ));
    }
    Ok(len - hdr.len())
}

pub(super) async fn send(device: &AsyncDevice, packet: &[u8]) -> io::Result<()> {
    let len = device
        .send_vectored(&[IoSlice::new(&HEADER), IoSlice::new(packet)])
        .await?;
    if len != HEADER.len() + packet.len() {
        return Err(io::ErrorKind::WriteZero.into());
    }
    Ok(())
}

#[derive(Default)]
pub(super) struct Batch {
    table: GROTable,
    packets: [Vec<u8>; BATCH_SIZE],
    count: usize,
}

impl Batch {
    pub fn push(&mut self, packet: &[u8]) {
        let target = &mut self.packets[self.count];
        target.clear();
        target.extend_from_slice(&HEADER);
        target.extend_from_slice(packet);
        self.count += 1;
    }

    pub async fn flush(&mut self, device: &AsyncDevice) -> io::Result<usize> {
        let count = std::mem::take(&mut self.count);
        if count == 1 {
            send(device, &self.packets[0][HEADER.len()..]).await?;
        } else {
            device
                .send_multiple(&mut self.table, &mut self.packets[..count], HEADER.len())
                .await?;
        }
        Ok(count)
    }
}
