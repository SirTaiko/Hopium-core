//! Ordered QUIC reads for Linux TCP relays. Keep at most one batch in flight.
use super::Stream;
use bytes::{Bytes, BytesMut};
use std::io::{self, IoSlice};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};

// Match the maximum Linux GSO train on downloads. The inbound relay
// reads a smaller batch since the destination socket can exert backpressure.
const DOWNLOAD_CHUNKS: usize = 44;
const UPLOAD_CHUNKS: usize = 32;
const MAX_CHUNKS: usize = DOWNLOAD_CHUNKS;
const _: () = assert!(UPLOAD_CHUNKS <= MAX_CHUNKS);

// An already-readable TCP socket can occupy the QUIC sender before other
// streams have sent their first response. Share the start of a download,
// then leave long transfers to Tokio's normal scheduling.
#[cfg(feature = "server")]
struct DownloadStart {
    remaining: usize,
    since_yield: usize,
}

#[cfg(feature = "server")]
impl DownloadStart {
    const START: usize = 2 * 1024 * 1024;
    const SMALL_READS: usize = 256 * 1024;

    fn new(inbound: bool) -> Self {
        Self {
            remaining: if inbound { Self::START } else { 0 },
            since_yield: 0,
        }
    }

    // Give siblings a chance to enqueue their first response before this
    // stream can fill the connection budget. Bulk reads still grow to 128 KiB.
    fn read_limit(&self, limit: usize) -> usize {
        if self.remaining > Self::START - Self::SMALL_READS {
            limit.min(16 * 1024)
        } else {
            limit
        }
    }

    fn should_yield(&mut self, written: usize) -> bool {
        if self.remaining == 0 {
            return false;
        }
        self.since_yield += written;
        if self.since_yield < 8 * 1024 {
            return false;
        }
        self.remaining = self.remaining.saturating_sub(self.since_yield);
        self.since_yield = 0;
        true
    }
}

/// A full connection wakes several writers on the same ACK. A bulk
/// response that immediately polls again can repeatedly take all the
/// credit before a new response writes even its header. Give other
/// tasks one turn *after* a blocked poll, without a timer or a lock.
async fn write_turn<T>(
    bulk: bool,
    mut write: impl FnMut(&mut std::task::Context<'_>) -> std::task::Poll<T>,
) -> T {
    use std::{future::poll_fn, task::Poll};
    loop {
        let mut waited = false;
        let result = poll_fn(|cx| {
            if waited {
                return Poll::Ready(None);
            }
            let next = write(cx);
            waited = bulk && next.is_pending();
            next.map(Some)
        })
        .await;
        if let Some(result) = result {
            return result;
        }
        tokio::task::yield_now().await;
    }
}

impl Stream {
    /// Raise the ceiling for a local Linux TCP producer. Retained
    /// blocks are still charged to the same group or listener budget.
    #[doc(hidden)]
    pub fn local_tcp_batches(
        &mut self,
        local: bool,
    ) -> impl Fn() -> bool + Send + Sync + Unpin + use<> {
        self.tcp_source_batches(local, false)
    }

    /// Enrol a local producer. A pooled route uses a smaller ceiling
    /// and the same hint for its deferred receive-buffer policy.
    #[doc(hidden)]
    pub fn tcp_source_batches(
        &mut self,
        local: bool,
        pooled: bool,
    ) -> impl Fn() -> bool + Send + Sync + Unpin + use<> {
        let single = pooled && !local && self._client.is_some();

        let hint = self
            .credit
            .as_mut()
            .filter(|_| local || single)
            .map(|writer| {
                writer.local_limit = if local {
                    512 * 1024
                } else {
                    crate::credit::POOLED_READ
                };
                writer.bulk_hint()
            });
        move || hint.as_ref().is_some_and(|active| active())
    }

    /// Relay a connected TCP socket while keeping the QUIC session alive.
    /// The callbacks count bytes accepted by QUIC and read from QUIC, respectively.
    pub async fn relay_tcp(
        &mut self,
        mut input: impl AsyncRead + Unpin,
        mut output: impl AsyncWrite + Unpin,
        sent: impl Fn(usize),
        received: impl Fn(usize),
    ) -> io::Result<()> {
        // This relay owns both halves and polls them in the same task.
        self.recv.clear_writer();
        // The two halves run in the same task. One completed reverse
        // write can qualify the next small TCP read, never a stream of
        // one-way writes. The flag carries no credit or data.
        use std::sync::atomic::{AtomicBool, Ordering};
        let replied = AtomicBool::new(false);
        let meter = self.credit.as_ref().and_then(|w| w.reply_meter());
        #[cfg(feature = "network-upload")]
        let (network_source, network_receiver) = self
            ._client
            .as_deref()
            .and_then(|client| client.dispatch_id())
            .zip(self.credit.as_ref().and_then(|w| w.dispatch_group()))
            .map(|(id, group)| {
                let (source, replies) = crate::network::pair(group, id);
                (Some(source), Some(replies))
            })
            .unwrap_or_default();
        let upload = async {
            #[cfg(feature = "network-upload")]
            let mut network = network_source;
            // The Linux client shares its retransmission budget across
            // multiple outbounds. Avoid a separate FIFO wait per 32 KiB.
            let shared = self
                .credit
                .as_ref()
                .is_some_and(|writer| writer.local_limit > 128 * 1024);
            let client = self._client.is_some();
            let maximum = self.credit.as_ref().map_or(128 * 1024, |c| c.local_limit);
            #[cfg(feature = "server")]
            let mut start = DownloadStart::new(self._client.is_none());
            // Count real payload producers, not configured profiles or
            // idle GET/probe streams. Drop the guard on EOF or cancellation.
            let mut initial = if shared {
                crate::credit::Active::WARMUP
            } else {
                0
            };
            let mut activity = None::<crate::credit::Active>;
            let mut capacity = 8192;
            #[cfg(feature = "server")]
            let mut bulk = false;
            let mut buf = BytesMut::with_capacity(capacity);
            loop {
                let limit = if activity.as_ref().is_some_and(|x| x.wide()) {
                    maximum
                } else if client {
                    32 * 1024
                } else {
                    128 * 1024
                };
                if capacity > limit {
                    capacity = limit;
                    buf = BytesMut::new();
                }
                #[cfg(feature = "network-upload")]
                let network_read = if let Some(source) = &mut network {
                    Some(
                        source
                            .read(
                                &mut input,
                                &mut buf,
                                &mut capacity,
                                &self.send,
                                !replied.load(Ordering::Relaxed),
                            )
                            .await?,
                    )
                } else {
                    None
                };
                #[cfg(not(feature = "network-upload"))]
                let network_read: Option<usize> = None;
                let n = if let Some(n) = network_read {
                    n
                } else {
                    if buf.capacity() == 0 {
                        buf = BytesMut::with_capacity(capacity);
                    }
                    crate::credit::Active::read(
                        &mut activity,
                        &mut initial,
                        &mut input,
                        &mut buf,
                        &mut capacity,
                    )
                    .await?
                };
                if n == 0 {
                    Self::prepare_fin(&mut self.credit, self._client.as_deref());
                    return self.send.shutdown().await;
                }
                #[cfg(feature = "server")]
                let limit = start.read_limit(limit);
                if n == capacity && capacity < limit {
                    capacity *= 2;
                }
                // A tiny frame must not pin a large allocation on the
                // retransmission queue. Transfer a well-filled buffer to QUIC.
                let (mut pending, allocation) = if n < buf.capacity() / 2 {
                    let bytes = Bytes::copy_from_slice(&buf);
                    buf.clear();
                    (bytes, n)
                } else {
                    let block = std::mem::take(&mut buf);
                    let size = block.capacity();
                    (block.freeze(), size)
                };
                let mut lane_credit = None;
                let reply_len = if replied.load(Ordering::Relaxed) {
                    replied.store(false, Ordering::Relaxed);
                    if n <= crate::credit::Writer::REPLY_LIMIT {
                        self.credit.as_ref().map_or(0, |w| w.reply_suffix(n))
                    } else {
                        0
                    }
                } else {
                    0
                };
                while !pending.is_empty() {
                    #[cfg(feature = "network-upload")]
                    if let Some(source) = &mut network
                        && let Some(n) = source
                            .dispatch(
                                self._client.as_deref().expect("network client"),
                                self.credit.as_mut().expect("network writer"),
                                &mut self.send,
                                &mut pending,
                                allocation,
                            )
                            .await?
                    {
                        if n == 0 {
                            return Err(io::ErrorKind::WriteZero.into());
                        }
                        source.sent(n, &self.send);
                        sent(n);
                        continue;
                    }
                    #[cfg(feature = "server")]
                    let share = bulk
                        && self
                            .inbound_streams
                            .as_ref()
                            .is_some_and(crate::server::ActivePeer::contended);
                    #[cfg(not(feature = "server"))]
                    let share = false;
                    let written = write_turn(share, |cx| {
                        let reply = pending.len() == reply_len;
                        let result = crate::credit::poll_offer(
                            cx,
                            &mut self.send,
                            &mut self.credit,
                            &mut pending,
                            allocation,
                            reply,
                            |data| match &activity {
                                Some(active) => active.claim(data, lane_credit.take()),
                                _ => Some(data),
                            },
                        );
                        Self::writer_waiting(
                            self._client.as_deref(),
                            self.credit.as_ref(),
                            result.is_pending(),
                        );
                        result
                    })
                    .await?;
                    #[cfg(feature = "server")]
                    {
                        bulk = self._client.is_none();
                    }
                    let Some(written) = written else {
                        // This lane already has too much pending. Its own
                        // permit must precede the next shared request so
                        // other lanes can use the returned global grant.
                        let active = activity.as_ref().expect("active lane declined this grant");
                        lane_credit = active.reserve_lane(&self.send, pending.len()).await?;
                        continue;
                    };
                    if written == 0 {
                        return Err(io::ErrorKind::WriteZero.into());
                    }
                    if initial != 0 {
                        initial = initial.saturating_sub(written);
                        if initial == 0
                            && activity.is_none()
                            && self.credit.as_ref().is_some_and(|w| !w.may_join())
                        {
                            // Stay on ordinary reads. Recheck by bytes served,
                            // without queuing a permit or a timer for a reply.
                            initial = crate::credit::Active::WARMUP;
                        }
                        if initial == 0 {
                            let times = self.send.path_delays();
                            let near = crate::credit::Active::near(times);
                            if let Some(active) = &mut activity {
                                active.update(near);
                            } else {
                                let lane = if maximum == crate::credit::POOLED_READ {
                                    self._client.as_ref().map(|client| {
                                        client
                                            .lane
                                            .get_or_init(crate::credit::UploadLane::new)
                                            .clone()
                                    })
                                } else {
                                    None
                                };
                                activity =
                                    self.credit.as_mut().and_then(|w| w.begin_path(near, lane));
                            }
                            if activity.is_some() {
                                initial = crate::credit::Active::RECHECK;
                            }
                        }
                    }
                    #[cfg(feature = "network-upload")]
                    if let Some(source) = &mut network {
                        source.sent(written, &self.send);
                    }
                    sent(written);
                }
                #[cfg(feature = "server")]
                if start.should_yield(n) {
                    tokio::task::yield_now().await;
                }
            }
        };
        let download = async {
            let mut observer = meter;
            #[cfg(feature = "network-upload")]
            let mut reverse = network_receiver;
            std::future::poll_fn(|cx| self.recv.poll_confirm(cx)).await?;
            let recv = self.recv.confirmed();
            // Ordered chunks can span multiple QUIC packets. Don't take more
            // data until the current batch has reached the TCP socket.
            let mut chunks = [const { Bytes::new() }; MAX_CHUNKS];
            let limit = if self._client.is_some() {
                DOWNLOAD_CHUNKS
            } else {
                UPLOAD_CHUNKS
            };
            while let Some(n) = recv.read_chunks(&mut chunks[..limit]).await? {
                let batch = &mut chunks[..n];
                let bytes = batch.iter().map(|b| b.len()).sum();
                received(bytes);
                write_batch(&mut output, batch).await?;
                replied.store(true, Ordering::Relaxed);
                #[cfg(feature = "network-upload")]
                if let Some(observer) = &mut reverse {
                    observer.received(bytes);
                }
                if let Some(obs) = observer.as_mut() {
                    obs.delivered(bytes);
                }
                batch.fill(Bytes::new());
            }
            output.shutdown().await
        };
        let result = tokio::try_join!(upload, download).map(|_| ());
        if matches!(self.recv, crate::Receive::Failed) {
            self.failed_confirmation();
        }
        result
    }
}

fn write_batch(
    out: &mut (impl AsyncWrite + Unpin),
    mut chunks: &[Bytes],
) -> impl std::future::Future<Output = io::Result<()>> {
    use std::{future::poll_fn, pin::Pin, task::Poll};

    // The iovecs live only for this poll. Resume at the first unwritten byte.
    let mut offset = 0;
    poll_fn(move |cx| {
        let mut views = [IoSlice::new(&[]); MAX_CHUNKS];
        for (view, chunk) in views.iter_mut().zip(chunks) {
            *view = IoSlice::new(chunk);
        }
        let mut pending = &mut views[..chunks.len()];
        IoSlice::advance_slices(&mut pending, offset);
        while !pending.is_empty() {
            match Pin::new(&mut *out).poll_write_vectored(cx, pending) {
                Poll::Pending => {
                    // advance_slices shortens just the first remaining view.
                    chunks = &chunks[chunks.len() - pending.len()..];
                    offset = chunks[0].len() - pending[0].len();
                    return Poll::Pending;
                }
                Poll::Ready(Err(e)) if e.kind() == io::ErrorKind::Interrupted => continue,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(0)) => return Poll::Ready(Err(io::ErrorKind::WriteZero.into())),
                Poll::Ready(Ok(n)) => IoSlice::advance_slices(&mut pending, n),
            }
        }
        Poll::Ready(Ok(()))
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::AsyncReadExt;

    #[cfg(feature = "server")]
    #[test]
    fn download_start_is_bounded_and_skips_client_uploads() {
        let mut client = DownloadStart::new(false);
        let mut server = DownloadStart::new(true);
        assert_eq!(client.read_limit(32 * 1024), 32 * 1024);
        for turn in 0..=256 {
            let expected = if turn < 32 { 16 * 1024 } else { 128 * 1024 };
            assert_eq!(server.read_limit(128 * 1024), expected);
            assert!(!server.should_yield(8191));
            assert_eq!(server.should_yield(1), turn < 256);
            assert!(!client.should_yield(8 * 1024));
        }
        let mut partial = DownloadStart::new(true);
        assert!(partial.should_yield(DownloadStart::SMALL_READS - 1));
        assert_eq!(partial.read_limit(128 * 1024), 16 * 1024);
        assert!(partial.should_yield(16 * 1024));
        assert_eq!(partial.read_limit(128 * 1024), 128 * 1024);
        for _ in 0..14 {
            assert!(partial.should_yield(128 * 1024));
        }
        assert!(!partial.should_yield(256 * 1024));
    }

    #[tokio::test]
    async fn only_blocked_bulk_responses_defer_their_retry() {
        use std::{cell::Cell, pin::pin, task::Poll};

        for bulk in [false, true] {
            let polls = Cell::new(0);
            let mut write = pin!(write_turn(bulk, |cx| {
                let n = polls.get();
                polls.set(n + 1);
                if n == 0 {
                    cx.waker().wake_by_ref();
                    Poll::Pending
                } else {
                    Poll::Ready(7)
                }
            }));
            assert!(futures_util::poll!(write.as_mut()).is_pending());
            if bulk {
                assert!(futures_util::poll!(write.as_mut()).is_pending());
                assert_eq!(polls.get(), 1);
            }
            assert_eq!(write.await, 7);
            assert_eq!(polls.get(), 2);

            let mut ready = pin!(write_turn(bulk, |_| Poll::Ready(3)));
            assert_eq!(futures_util::poll!(ready.as_mut()), Poll::Ready(3));
        }
    }

    #[tokio::test]
    async fn partial_writes_advance_across_chunk_boundaries() {
        let chunks = [
            Bytes::from_static(b"ab"),
            Bytes::from_static(b"cdefg"),
            Bytes::from_static(b"h"),
        ];
        let (mut input, mut output) = tokio::io::duplex(3);
        let mut received = Vec::new();
        let send = async {
            write_batch(&mut output, &chunks).await.unwrap();
            output.shutdown().await.unwrap();
        };
        let ((), read) = tokio::join!(send, input.read_to_end(&mut received));
        assert_eq!(read.unwrap(), 8);
        assert_eq!(received, b"abcdefgh");
    }

    #[tokio::test]
    async fn full_batch_resumes_after_partial_writes_without_losing_bytes() {
        let chunks: [Bytes; MAX_CHUNKS] = std::array::from_fn(|i| {
            if i % 5 == 0 || i == MAX_CHUNKS - 1 {
                Bytes::new()
            } else {
                Bytes::from(vec![i as u8; i + 1])
            }
        });
        let (mut input, mut output) = tokio::io::duplex(7);
        let mut received = Vec::new();
        let send = async {
            write_batch(&mut output, &chunks).await.unwrap();
            output.shutdown().await.unwrap();
        };
        let ((), read) = tokio::join!(send, input.read_to_end(&mut received));
        let expected = chunks.concat();
        assert_eq!(read.unwrap(), expected.len());
        assert_eq!(received, expected);
    }

    #[tokio::test]
    async fn empty_batch_is_a_noop_but_data_reports_a_closed_peer() {
        let (input, mut output) = tokio::io::duplex(1);
        drop(input);
        write_batch(&mut output, &[]).await.unwrap();
        write_batch(&mut output, &[Bytes::new(), Bytes::new()])
            .await
            .unwrap();
        let error = write_batch(&mut output, &[Bytes::new(), Bytes::from_static(b"x")])
            .await
            .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::BrokenPipe);
    }

    #[tokio::test]
    async fn closing_the_peer_after_a_partial_write_reports_an_error() {
        let chunks = [Bytes::from_static(b"ab"), Bytes::from_static(b"cd")];
        let (mut input, mut output) = tokio::io::duplex(1);
        let close = async move {
            assert_eq!(input.read_u8().await.unwrap(), b'a');
        };
        let (sent, ()) = tokio::join!(write_batch(&mut output, &chunks), close);
        assert_eq!(sent.unwrap_err().kind(), io::ErrorKind::BrokenPipe);
    }
}
