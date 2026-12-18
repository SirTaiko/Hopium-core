//! Bound the payload actually retained by the QUIC retransmission queues.
//! A stream with nothing to send must not reserve a fraction of the window.
use bytes::{Buf, Bytes};
use quinn::SendStream;
use std::{
    io,
    sync::Arc,
    task::{Context, Poll, ready},
};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio_util::sync::PollSemaphore;

/// A common retransmission budget for a set of client outbounds. An idle
/// connection reserves no payload. Clones share a single 32 MiB pool.
#[cfg(any(target_os = "linux", windows))]
#[derive(Clone)]
pub struct UploadGroup(pub(crate) Pool);

#[cfg(any(target_os = "linux", windows))]
impl Default for UploadGroup {
    fn default() -> Self {
        Self(Pool::new(32 * 1024 * 1024))
    }
}

#[derive(Clone)]
pub(crate) struct Pool(Arc<Semaphore>);

impl Pool {
    pub(crate) fn new(bytes: usize) -> Self {
        Self(Arc::new(Semaphore::new(bytes)))
    }

    pub(crate) fn writer(&self) -> Writer {
        Writer(PollSemaphore::new(self.0.clone()))
    }
}

pub(crate) struct Writer(PollSemaphore);

// The owner stays alive through Bytes::split_to, including selective ACKs.
// A connection handle here would form an ownership cycle.
struct Retained {
    bytes: Bytes,
    _permit: OwnedSemaphorePermit,
}

impl AsRef<[u8]> for Retained {
    fn as_ref(&self) -> &[u8] {
        &self.bytes
    }
}

impl Writer {
    fn retain(
        &mut self,
        cx: &mut Context<'_>,
        len: usize,
        make: impl FnOnce(usize) -> Bytes,
    ) -> Poll<io::Result<Bytes>> {
        // Bound each FIFO reservation to one existing server relay read.
        let len = len.min(128 * 1024);
        let permit =
            ready!(self.0.poll_acquire_many(cx, len as u32)).ok_or(io::ErrorKind::BrokenPipe)?;
        Poll::Ready(Ok(Bytes::from_owner(Retained {
            bytes: make(len),
            _permit: permit,
        })))
    }

    pub(crate) fn poll_slice(
        &mut self,
        cx: &mut Context<'_>,
        send: &mut SendStream,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let bytes = ready!(self.retain(cx, buf.len(), |n| Bytes::copy_from_slice(&buf[..n])))?;
        Poll::Ready(Ok(ready!(send.poll_write_chunks(cx, &mut [bytes]))?.bytes))
    }
}

pub(crate) fn poll_chunk(
    cx: &mut Context<'_>,
    send: &mut SendStream,
    credit: &mut Option<Writer>,
    chunk: &mut Bytes,
) -> Poll<io::Result<usize>> {
    let n = if let Some(writer) = credit {
        let bytes = ready!(writer.retain(cx, chunk.len(), |n| {
            // External callers may supply a whole file. Do not retain it
            // just to retransmit a small prefix.
            if chunk.len() > n * 2 {
                Bytes::copy_from_slice(&chunk[..n])
            } else {
                chunk.slice(..n)
            }
        }))?;
        // A pending/failed write drops the reservation and leaves the caller's
        // bytes alone. A partial write retains the backing block until ACK.
        let n = ready!(send.poll_write_chunks(cx, &mut [bytes]))?.bytes;
        chunk.advance(n);
        n
    } else {
        ready!(send.poll_write_chunks(cx, std::slice::from_mut(chunk)))?.bytes
    };
    Poll::Ready(Ok(n))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{future::poll_fn, task::Waker};

    #[tokio::test]
    async fn crossing_peer_thresholds_only_charges_retained_payload() {
        let total = 1024 * 1024;
        let pool = Pool::new(total);
        let other = Pool::new(total);
        let mut fast = pool.writer();
        let mut slow = Vec::new();
        for n in [1, 8, 9, 32, 33, 125, 512, 1000, 1024, 125, 32, 8, 0] {
            slow.truncate(n);
            while slow.len() < n {
                let mut writer = pool.writer();
                let held = poll_fn(|cx| writer.retain(cx, 128, |_| Bytes::from_static(&[1; 128])))
                    .await
                    .unwrap();
                slow.push((writer, held));
            }
            let bulk = poll_fn(|cx| fast.retain(cx, 128 * 1024, |len| Bytes::from(vec![2; len])))
                .await
                .unwrap();
            assert_eq!(pool.0.available_permits(), total - 128 * n - bulk.len());
            assert_eq!(other.0.available_permits(), total);
            drop(bulk);
            assert_eq!(pool.0.available_permits(), total - 128 * n);
        }
    }

    #[tokio::test]
    async fn reservations_follow_retained_slices_not_stream_or_writer_lifetimes() {
        let pool = Pool::new(1024);
        let mut writer = pool.writer();
        let data = Bytes::from_static(&[9; 1024]);
        let mut block = poll_fn(|cx| writer.retain(cx, 1024, |n| data.slice(..n)))
            .await
            .unwrap();
        assert_eq!(block.as_ptr(), data.as_ptr());
        let prefix = block.split_to(256);
        drop(block);
        drop(writer);
        assert_eq!(pool.0.available_permits(), 0);
        let mut other = pool.writer();
        assert!(
            other
                .retain(
                    &mut Context::from_waker(Waker::noop()),
                    10,
                    |_| unreachable!()
                )
                .is_pending()
        );
        drop(prefix);
        let small = poll_fn(|cx| other.retain(cx, 10, |n| data.slice(..n)))
            .await
            .unwrap();
        assert_eq!(pool.0.available_permits(), 1014);
        drop(small);
        assert_eq!(pool.0.available_permits(), 1024);
    }

    #[tokio::test]
    async fn cancelling_a_queued_writer_returns_its_credit_to_the_next_peer() {
        let pool = Pool::new(1024);
        let idle: Vec<_> = (0..1000).map(|_| pool.writer()).collect();
        let mut fast = pool.writer();
        let bytes = poll_fn(|cx| fast.retain(cx, 900, |n| Bytes::from(vec![1; n])))
            .await
            .unwrap();
        let mut waiting = pool.writer();
        let mut next = pool.writer();
        let mut cx = Context::from_waker(Waker::noop());
        assert!(
            waiting
                .retain(&mut cx, 512, |_| unreachable!())
                .is_pending()
        );
        assert!(next.retain(&mut cx, 64, |_| unreachable!()).is_pending());
        drop(waiting);
        let small = poll_fn(|cx| next.retain(cx, 64, |n| Bytes::from(vec![2; n])))
            .await
            .unwrap();
        assert_eq!(pool.0.available_permits(), 60);
        drop((idle, small, bytes));
        assert_eq!(pool.0.available_permits(), 1024);
    }

    #[cfg(all(feature = "server", any(target_os = "linux", windows)))]
    #[tokio::test]
    async fn quic_ack_reset_and_cancelled_write_return_credit_without_closing_readers()
    -> io::Result<()> {
        use crate::{ClientConfig, Request, Server, ServerConfig};
        use std::{net::Ipv4Addr, time::Duration};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        const SIZE: usize = 64 * 1024;
        tokio::time::timeout(Duration::from_secs(10), async {
            let pair = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
            let pem = pair.cert.pem();
            let auth = fastrand::u64(..).to_string();
            let server = Server::bind(
                (Ipv4Addr::LOCALHOST, 0).into(),
                ServerConfig::new(&pem, &pair.signing_key.serialize_pem(), vec![auth.clone()])?,
            )?;
            let pool = Pool::new(SIZE);
            let config = ClientConfig::new(
                Ipv4Addr::LOCALHOST.to_string(),
                server.local_addr()?.port(),
                "localhost".into(),
                auth,
                Some(pem),
            )?
            .with_upload_group(UploadGroup(pool.clone()));
            let open = || async {
                let client = config.connect().await?;
                let stream = client.open_tcp_fast("127.0.0.1:8080").await?;
                let Request::Tcp(req) = server.accept().await? else {
                    panic!("expected a TCP request")
                };
                Ok::<_, io::Error>((stream, req.accept().await?))
            };
            let (mut first, mut a) = open().await?;
            let (mut other, mut b) = open().await?;
            let (mut last, _c) = open().await?;
            // No yield between these polls on the single-threaded runtime.
            // The first write is accepted by QUIC but cannot yet be ACKed.
            let mut chunk = Bytes::from(vec![37; SIZE]);
            let mut held = Bytes::from_static(b"unchanged");
            {
                let mut cx = Context::from_waker(Waker::noop());
                assert!(matches!(
                    first.poll_write_chunk(&mut cx, &mut chunk),
                    Poll::Ready(Ok(SIZE))
                ));
                assert!(chunk.is_empty());
                assert_eq!(pool.0.available_permits(), 0);
                assert!(other.poll_write_chunk(&mut cx, &mut held).is_pending());
            }
            assert_eq!(held, "unchanged");
            other.shutdown().await?;
            assert_eq!(b.read(&mut [0]).await?, 0);
            b.write_all(b"r").await?;
            assert_eq!(other.read_u8().await?, b'r');
            first.shutdown().await?;
            let mut body = Vec::new();
            a.read_to_end(&mut body).await?;
            assert_eq!(body, vec![37; SIZE]);
            assert_eq!(first.send.stopped().await.map_err(io::Error::other)?, None);
            assert_eq!(pool.0.available_permits(), SIZE);
            let body = vec![13; SIZE];
            assert_eq!(last.write(&body).await?, SIZE);
            assert_eq!(pool.0.available_permits(), 0);
            last.send.reset(0u32.into()).map_err(io::Error::other)?;
            let permit = pool
                .0
                .clone()
                .acquire_many_owned(SIZE as u32)
                .await
                .unwrap();
            drop(permit);
            assert_eq!(pool.0.available_permits(), SIZE);
            Ok(())
        })
        .await?
    }
}
