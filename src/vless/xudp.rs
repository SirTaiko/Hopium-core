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
        let n = u16::try_from(payload.len()).map_err(|_| invalid("XUDP datagram too large"))?;
        let frame = &mut self.frame;
        frame.clear();
        frame.reserve(2 + MAX_META + 2 + payload.len());
        frame.extend_from_slice(&[0, 0]);
        frame.extend_from_slice(&id.to_be_bytes());
        frame.extend_from_slice(&[if first { NEW } else { KEEP }, DATA, UDP]);
        put_target(frame, host, port)?;
        if first {
            // No cross-connection migration of this UDP association.
            frame.extend_from_slice(&[0; 8]);
        }
        let meta = (frame.len() - 2) as u16;
        frame[..2].copy_from_slice(&meta.to_be_bytes());
        frame.extend_from_slice(&n.to_be_bytes());
        frame.extend_from_slice(payload);
        Ok(frame)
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
