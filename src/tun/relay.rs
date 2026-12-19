//! Host transport policy for an accepted netstack stream. Keep prefix replay,
//! byte accounting and the optional QUIC writer on the engine side.
use crate::{engine::Stream, meter::Meter};
use bytes::{Buf, BytesMut};
use hopium_netstack::{Chunk, Relay, UploadMode};
use std::{
    io,
    pin::Pin,
    task::{Context, Poll, ready},
};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

fn upload(
    stream: &mut Relay,
    cx: &mut Context<'_>,
    remote: &mut Stream,
    prefix: &mut BytesMut,
) -> Poll<io::Result<usize>> {
    if !prefix.is_empty() {
        let n = ready!(Pin::new(remote).poll_write(cx, prefix))?;
        if n == 0 {
            return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
        }
        prefix.advance(n);
        if prefix.is_empty() {
            *prefix = BytesMut::new();
        }
        return Poll::Ready(Ok(n));
    }
    stream.poll_upload(cx, |cx, chunk| match chunk {
        Chunk::Borrowed(data) => Pin::new(remote).poll_write(cx, data),
        Chunk::Owned(data) => {
            let send = Meter::quic_writer(remote)
                .ok_or_else(|| io::Error::other("TUN upload transport changed"))?;
            send(cx, data)
        }
    })
}

fn download(
    stream: &mut Relay,
    cx: &mut Context<'_>,
    remote: &mut Stream,
) -> Poll<io::Result<usize>> {
    stream.poll_download(cx, |cx, spare| {
        let mut dst = ReadBuf::new(spare);
        ready!(Pin::new(remote).poll_read(cx, &mut dst))?;
        Poll::Ready(Ok(dst.filled().len()))
    })
}

/// Keep download live even when the peer is slow to accept the sniff prefix.
pub(super) async fn run(
    stream: hopium_netstack::Stream,
    mut remote: Stream,
    mut prefix: BytesMut,
) -> io::Result<()> {
    let mode = if Meter::quic_writer(&mut remote).is_some() {
        UploadMode::Owned
    } else {
        UploadMode::Borrowed
    };
    let mut stream = stream.into_relay(mode);
    let mut dirty = false;
    let mut finishing = false;
    let mut upload_done = false;
    let mut download_done = false;
    std::future::poll_fn(|cx| {
        for _ in 0..16 {
            let mut progress = false;
            if !upload_done {
                if !finishing {
                    match upload(&mut stream, cx, &mut remote, &mut prefix)? {
                        Poll::Ready(0) => finishing = true,
                        Poll::Ready(_) => {
                            dirty = true;
                            progress = true;
                        }
                        Poll::Pending if dirty => {
                            if Pin::new(&mut remote).poll_flush(cx)?.is_ready() {
                                dirty = false;
                            }
                        }
                        Poll::Pending => {}
                    }
                }
                if finishing && Pin::new(&mut remote).poll_shutdown(cx)?.is_ready() {
                    upload_done = true;
                }
            }
            if !download_done && let Poll::Ready(n) = download(&mut stream, cx, &mut remote)? {
                download_done = n == 0;
                progress = true;
            }
            if upload_done && download_done {
                return Poll::Ready(Ok(()));
            }
            if !progress {
                return Poll::Pending;
            }
        }
        // Avoid monopolizing a worker when both peers stay writable.
        cx.waker().wake_by_ref();
        Poll::Pending
    })
    .await
}
