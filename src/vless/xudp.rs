//! XUDP on one VLESS multiplexed stream. This core opens one session per
//! stream. The session ID is local to that stream and is echoed in replies.
use super::{invalid, put_target};
use std::io;
use tokio::io::{AsyncWrite, AsyncWriteExt};

// Mux ID, status, flags, network, port, address kind, length, domain, global ID.
pub(super) const MAX_META: usize = 2 + 3 + 2 + 2 + 255 + 8;
const NEW: u8 = 1;
const KEEP: u8 = 2;
const DATA: u8 = 1;
const UDP: u8 = 2;

#[cfg(feature = "vless-inbound")]
pub(crate) enum Response {
    Routed(crate::datagram::Packet),
    Frame(bytes::BytesMut),
}

#[cfg(feature = "vless-inbound")]
impl Response {
    /// Join only contiguous, already queued frames. No timer, additional
    /// allocation or payload copy. Return the first non-adjacent item so the
    /// writer can preserve order across destinations and buffer boundaries.
    pub(crate) fn coalesce(
        &mut self,
        queue: &mut tokio::sync::mpsc::Receiver<Self>,
    ) -> Option<Self> {
        let Self::Frame(batch) = self else {
            return None;
        };
        for _ in 1..4 {
            if batch.len() >= 8192 {
                break;
            }
            match queue.try_recv().ok()? {
                Self::Routed(p) => return Some(Self::Routed(p)),
                Self::Frame(next) => {
                    if let Err(next) = batch.try_unsplit(next) {
                        return Some(Self::Frame(next));
                    }
                }
            }
        }
        None
    }
}

#[cfg(feature = "vless-inbound")]
pub(crate) struct Direct {
    header: Vec<u8>,
    buffer: bytes::BytesMut,
}

#[cfg(feature = "vless-inbound")]
impl Direct {
    pub(crate) fn new(id: u16, source: std::net::SocketAddr) -> io::Result<Self> {
        let mut header = Encoder::default();
        header.encode(id, &source.ip().to_string(), source.port(), false, &[])?;
        Ok(Self {
            header: header.frame,
            buffer: bytes::BytesMut::new(),
        })
    }

    pub(crate) async fn receive(
        &mut self,
        socket: &tokio::net::UdpSocket,
    ) -> io::Result<(bytes::BytesMut, usize)> {
        let offset = self.header.len();
        let (mut frame, n) =
            crate::datagram::recv_prefixed(socket, &mut self.buffer, None, &self.header).await?;
        let len = u16::try_from(n).map_err(|_| invalid("XUDP datagram too large"))?;
        frame[offset - 2..offset].copy_from_slice(&len.to_be_bytes());
        Ok((frame, n))
    }
}

#[derive(Default)]
pub(crate) struct Encoder {
    frame: Vec<u8>,
}

impl Encoder {
    fn encode(
        &mut self,
        id: u16,
        host: &str,
        port: u16,
        first: bool,
        payload: &[u8],
    ) -> io::Result<&[u8]> {
        self.frame.clear();
        self.append(id, host, port, first, payload)?;
        Ok(&self.frame)
    }

    fn append(
        &mut self,
        id: u16,
        host: &str,
        port: u16,
        first: bool,
        payload: &[u8],
    ) -> io::Result<()> {
        let n = u16::try_from(payload.len()).map_err(|_| invalid("XUDP datagram too large"))?;
        let frame = &mut self.frame;
        let start = frame.len();
        frame.reserve(2 + MAX_META + 2 + payload.len());
        frame.extend_from_slice(&[0, 0]);
        frame.extend_from_slice(&id.to_be_bytes());
        frame.extend_from_slice(&[if first { NEW } else { KEEP }, DATA, UDP]);
        put_target(frame, host, port)?;
        if first {
            // No cross-connection migration of this UDP association.
            frame.extend_from_slice(&[0; 8]);
        }
        let meta = (frame.len() - start - 2) as u16;
        frame[start..start + 2].copy_from_slice(&meta.to_be_bytes());
        frame.extend_from_slice(&n.to_be_bytes());
        frame.extend_from_slice(payload);
        Ok(())
    }

    // Only KEEP frames on one already selected destination can be joined.
    // Send at once if there is no next datagram. The first NEW stays alone.
    #[cfg(feature = "tun")]
    pub(crate) async fn write_tun(
        &mut self,
        stream: &mut (impl AsyncWrite + Unpin),
        host: &str,
        port: u16,
        payload: &[u8],
        packets: &mut crate::sniff::UdpPackets,
    ) -> io::Result<(usize, usize)> {
        self.encode(0, host, port, false, payload)?;
        let mut count = 1;
        let mut bytes = payload.len();
        if bytes <= 2048 {
            while count < 4 {
                let Some(next) = packets.ready_tun(2048) else {
                    break;
                };
                self.append(0, host, port, false, next.payload())?;
                count += 1;
                bytes += next.payload().len();
            }
        }
        stream.write_all(&self.frame).await?;
        stream.flush().await?;
        Ok((count, bytes))
    }

    pub(crate) async fn write(
        &mut self,
        stream: &mut (impl AsyncWrite + Unpin),
        id: u16,
        host: &str,
        port: u16,
        first: bool,
        payload: &[u8],
    ) -> io::Result<()> {
        stream
            .write_all(self.encode(id, host, port, first, payload)?)
            .await?;
        stream.flush().await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vless::reality::read_xudp_from;

    #[cfg(feature = "vless-inbound")]
    #[tokio::test]
    async fn a_batch_stops_at_nonadjacent_frames_and_preserves_wire_boundaries() {
        let mut bytes = bytes::BytesMut::with_capacity(4096);
        let mut encoder = Encoder::default();
        let mut lengths = Vec::new();
        for i in 0..5 {
            let frame = encoder
                .encode(23, "192.0.2.1", 53, false, &[i; 160])
                .unwrap();
            lengths.push(frame.len());
            bytes.extend_from_slice(frame);
        }
        let ptr = bytes.as_ptr();
        let mut first = Response::Frame(bytes.split_to(lengths[0]));
        let (tx, mut rx) = tokio::sync::mpsc::channel(4);
        for &len in &lengths[1..] {
            tx.try_send(Response::Frame(bytes.split_to(len))).unwrap();
        }
        assert!(first.coalesce(&mut rx).is_none());
        assert_eq!(rx.len(), 1);
        let Response::Frame(batch) = first else {
            unreachable!()
        };
        assert_eq!(batch.as_ptr(), ptr);
        let mut wire = &batch[..];
        for i in 0..4 {
            let frame = encoder
                .encode(23, "192.0.2.1", 53, false, &[i; 160])
                .unwrap();
            assert!(wire.starts_with(frame));
            wire = &wire[frame.len()..];
        }
        assert!(wire.is_empty());
        let mut last = rx.try_recv().unwrap();
        let other = bytes::BytesMut::from(&b"other block"[..]);
        let other_ptr = other.as_ptr();
        tx.try_send(Response::Frame(other)).unwrap();
        let Response::Frame(next) = last.coalesce(&mut rx).unwrap() else {
            unreachable!()
        };
        assert_eq!(next.as_ptr(), other_ptr);
        assert!(rx.is_empty());
    }

    #[cfg(feature = "vless-inbound")]
    #[tokio::test]
    async fn direct_frames_match_the_encoder_across_reads_and_cancellation() -> io::Result<()> {
        use std::{pin::pin, time::Duration};
        use tokio::{net::UdpSocket, time::timeout};

        for address in ["127.0.0.1:0", "[::1]:0"] {
            let origin = UdpSocket::bind(address).await?;
            let sink = UdpSocket::bind(address).await?;
            let src = origin.local_addr()?;
            sink.connect(src).await?;
            origin.connect(sink.local_addr()?).await?;
            let mut reader = Direct::new(0xabcd, src)?;
            let mut encoder = Encoder::default();
            let mut retained = Vec::new();
            assert!(futures_util::poll!(pin!(reader.receive(&sink))).is_pending());
            let first = reader.buffer.as_ptr();
            for n in [160, 0, 1, 1500, 9000, 65_507, 23] {
                let data = vec![n as u8; n];
                origin.send(&data).await?;
                let (frame, size) =
                    timeout(Duration::from_secs(2), reader.receive(&sink)).await??;
                if retained.is_empty() {
                    assert_eq!(frame.as_ptr(), first);
                }
                assert_eq!(size, data.len());
                let expected =
                    encoder.encode(0xabcd, &src.ip().to_string(), src.port(), false, &data)?;
                assert_eq!(frame, expected);
                retained.push((frame, expected.to_vec()));
            }
            for (frame, expected) in retained {
                assert_eq!(frame, expected);
            }
        }
        Ok(())
    }

    #[test]
    fn new_frame_keeps_global_id_and_data_boundaries() {
        let mut encoder = Encoder::default();
        let data = encoder
            .encode(0, "192.0.2.1", 443, true, &[0xab, 0xcd])
            .unwrap();
        assert_eq!(
            data,
            &[
                0, 20, 0, 0, 1, 1, 2, 1, 187, 1, 192, 0, 2, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2, 0xab,
                0xcd
            ]
        );
        let ptr = data.as_ptr();
        let reply = encoder.encode(0xface, "a.test", 53, false, &[]).unwrap();
        assert_eq!(ptr, reply.as_ptr());
        assert_eq!(&reply[..11], &[0, 15, 0xfa, 0xce, 2, 1, 2, 0, 53, 2, 6]);
        assert_eq!(&reply[11..], b"a.test\0\0");
    }

    #[tokio::test]
    async fn keep_frames_support_empty_large_and_mixed_destinations() {
        let mut encoder = Encoder::default();
        let large = vec![7u8; 65535];
        for (host, data) in [
            ("2001:db8::1", large.as_slice()),
            ("192.0.2.64", &[]),
            ("example.test", b"again"),
        ] {
            let mut frame = encoder.encode(0, host, 1234, false, data).unwrap();
            let (src, packet) = read_xudp_from(&mut frame).await.unwrap();
            assert!(frame.is_empty());
            assert_eq!(src, Some((host.into(), 1234)));
            assert_eq!(packet, data);
        }
    }

    #[test]
    fn lengths_checked_before_emitting_any_bytes() {
        let mut encoder = Encoder::default();
        let frame = encoder.encode(0, &"x".repeat(255), 53, true, &[]).unwrap();
        assert_eq!(frame.len(), MAX_META + 4);
        assert!(encoder.encode(0, &"x".repeat(256), 53, true, &[]).is_err());
        assert!(encoder.encode(0, "name space", 53, false, &[]).is_err());
        assert!(
            encoder
                .encode(0, "::1", 53, false, &vec![0; 65536])
                .is_err()
        );
    }
}

#[cfg(all(test, feature = "tun"))]
#[tokio::test]
async fn immediate_continuation_preserves_whole_xudp_frames() -> io::Result<()> {
    use crate::sniff::{Captured, UdpPackets};
    use bytes::Bytes;
    use tokio::{
        sync::mpsc,
        time::{Duration, timeout},
    };
    let (sender, rx) = mpsc::channel(16);
    let mut packets = UdpPackets::tun(rx);
    for &(id, size) in &[(2, 160), (3, 0), (4, 1910), (5, 23), (6, 65507), (7, 8)] {
        let mut frame = vec![200; 28];
        frame.resize(28 + size, id);
        sender
            .try_send(Captured {
                packet: Bytes::from(frame),
                offset: 28,
                can_fragment: false,
            })
            .unwrap_or_else(|_| panic!("send failed"));
    }
    let (mut stream, mut peer) = tokio::io::duplex(11);
    let transfer = async {
        let mut enc = Encoder::default();
        let write = async {
            let (n, sz) = enc
                .write_tun(&mut stream, "test.example", 5300, &[1; 1200], &mut packets)
                .await?;
            assert_eq!((n, sz), (4, 3270));
            let next = packets.recv().await.unwrap();
            assert_eq!(next.as_ref(), &[5; 23]);
            let (n, sz) = enc
                .write_tun(&mut stream, "test.example", 5300, &next, &mut packets)
                .await?;
            assert_eq!((n, sz), (1, 23));
            assert_eq!(packets.recv().await.unwrap().as_ref(), vec![6; 65507]);
            assert_eq!(packets.recv().await.unwrap().as_ref(), &[7; 8]);
            // Open and empty. There must be no wait for a future message.
            let (n, sz) = enc
                .write_tun(&mut stream, "test.example", 5300, &[8; 160], &mut packets)
                .await?;
            assert_eq!((n, sz), (1, 160));
            stream.shutdown().await
        };
        let read = async {
            for (id, len) in [(1, 1200), (2, 160), (3, 0), (4, 1910), (5, 23), (8, 160)] {
                let (addr, msg) = crate::vless::reality::read_xudp_from(&mut peer).await?;
                assert_eq!(addr, Some(("test.example".to_owned(), 5300)));
                assert_eq!(msg, vec![id; len]);
            }
            Ok::<_, io::Error>(())
        };
        tokio::try_join!(write, read)?;
        Ok::<_, io::Error>(())
    };
    timeout(Duration::from_secs(3), transfer).await??;
    assert!(!sender.is_closed());
    Ok(())
}
