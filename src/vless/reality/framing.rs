//! Some servers reject a later Direct command after sending End. Keep the
//! outer TLS session in both directions if the peer ended padding first.
use super::Command;
use std::{
    io,
    pin::Pin,
    task::{Context, Poll, ready},
};
use tokio::io::AsyncWrite;
use xray_proxy::vless::VisionCommand;

pub(super) struct VisionWrite {
    // The pinned VisionStream submits one padded frame at a time, then the
    // unwritten suffix on a short write. The first frame starts with the UUID.
    before_command: Option<usize>,
    peer_ended: bool,
    keep_tls: bool,
}

fn command(frame: &[u8]) -> Option<VisionCommand> {
    let [cmd, hi, lo, pad_hi, pad_lo, body @ ..] = frame else {
        return None;
    };
    let content = usize::from(u16::from_be_bytes([*hi, *lo]));
    let padding = usize::from(u16::from_be_bytes([*pad_hi, *pad_lo]));
    if content + padding != body.len() {
        return None;
    }
    VisionCommand::try_from(*cmd).ok()
}

impl VisionWrite {
    pub(super) fn new(kind: Command) -> Self {
        Self {
            before_command: (kind == Command::Tcp).then_some(16),
            peer_ended: false,
            keep_tls: false,
        }
    }

    pub(super) fn peer_end(&mut self) {
        self.peer_ended = true;
    }

    pub(super) fn keep_tls(&self) -> bool {
        self.keep_tls
    }

    pub(super) fn poll_write<W: AsyncWrite + ?Sized>(
        &mut self,
        writer: Pin<&mut W>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        let Some(offset) = self.before_command else {
            return writer.poll_write(cx, bytes);
        };
        let cmd = bytes.get(offset..).and_then(command);
        let replace = self.peer_ended && cmd == Some(VisionCommand::Direct);
        let mut frame;
        let wire = if replace {
            frame = bytes.to_vec();
            frame[offset] = VisionCommand::End as u8;
            &frame[..]
        } else {
            bytes
        };
        let n = ready!(writer.poll_write(cx, wire))?;
        if n <= offset {
            self.before_command = Some(offset - n);
        } else if cmd == Some(VisionCommand::Continue) {
            self.before_command = Some(bytes.len() - n);
        } else {
            // Once the command byte is on the wire, the mode is irreversible.
            // Never inspect application bytes after End, or guess at a header
            // when the carrier submits an unfamiliar frame.
            self.before_command = None;
            self.keep_tls = replace;
        }
        Poll::Ready(Ok(n))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bytes::BytesMut;
    use std::{future::poll_fn, task::Waker};
    use tokio::io::{AsyncReadExt, duplex};
    use xray_proxy::vless::{DEFAULT_VISION_SEED, VisionPadding};

    fn frames() -> (BytesMut, BytesMut) {
        let mut padding = VisionPadding::new([2; 16], DEFAULT_VISION_SEED);
        let hello = padding
            .pad(BytesMut::from("hello"), VisionCommand::Continue, 3)
            .unwrap();
        let application = padding
            .pad(BytesMut::from("data"), VisionCommand::Direct, 1)
            .unwrap();
        (hello, application)
    }

    async fn transmit(tx: &mut VisionWrite, bytes: &[u8], capacity: usize) -> Vec<u8> {
        let (mut output, mut input) = duplex(capacity);
        let mut result = vec![0; bytes.len()];
        let mut pos = 0;
        while pos < bytes.len() {
            let n = poll_fn(|cx| tx.poll_write(Pin::new(&mut output), cx, &bytes[pos..]))
                .await
                .unwrap();
            assert_ne!(n, 0);
            if pos + n < bytes.len() {
                let mut cx = Context::from_waker(Waker::noop());
                assert!(
                    tx.poll_write(Pin::new(&mut output), &mut cx, &bytes[pos + n..])
                        .is_pending()
                );
            }
            input.read_exact(&mut result[pos..pos + n]).await.unwrap();
            pos += n;
        }
        result
    }

    #[tokio::test]
    async fn early_end_changes_only_the_command_on_short_writes() {
        let (hello, application) = frames();
        let mut expected = application.to_vec();
        expected[0] = VisionCommand::End as u8;
        for size in 1..=hello.len() {
            let mut tx = VisionWrite::new(Command::Tcp);
            assert_eq!(transmit(&mut tx, &hello, size).await, hello);
            tx.peer_end();
            assert_eq!(transmit(&mut tx, &application, size).await, expected);
            assert!(tx.keep_tls());
            // Even application bytes identical to a command pass unchanged.
            assert_eq!(transmit(&mut tx, &application, size).await, application);
        }
    }

    #[tokio::test]
    async fn a_late_end_never_reverses_direct_and_udp_is_unaffected() {
        let (hello, application) = frames();
        for kind in [Command::Tcp, Command::Udp] {
            let mut tx = VisionWrite::new(kind);
            assert_eq!(transmit(&mut tx, &hello, 1).await, hello);
            if kind == Command::Udp {
                tx.peer_end();
            }
            assert_eq!(transmit(&mut tx, &application, 1).await, application);
            tx.peer_end();
            assert!(!tx.keep_tls());
        }
    }

    #[tokio::test]
    async fn unframed_data_is_never_reinterpreted_as_a_command() {
        let (hello, application) = frames();
        for first in [VisionCommand::End as u8, 99] {
            let mut header = hello.clone();
            header[16] = first;
            let mut tx = VisionWrite::new(Command::Tcp);
            assert_eq!(transmit(&mut tx, &header, 2).await, header);
            tx.peer_end();
            assert_eq!(transmit(&mut tx, &application, 2).await, application);
            assert!(!tx.keep_tls());
        }
    }
}
