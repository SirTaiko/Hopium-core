use super::*;
use std::{future::poll_fn, time::Duration};
use tokio::{sync::mpsc, time::timeout};

#[derive(Debug)]
enum Action {
    Data(u8),
    Error(io::ErrorKind),
    Panic,
}

#[derive(Debug)]
struct Scripted {
    actions: std::sync::Mutex<mpsc::UnboundedReceiver<Action>>,
    calls: AtomicUsize,
}

impl AsyncUdpSocket for Scripted {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        unreachable!()
    }
    fn local_addr(&self) -> io::Result<SocketAddr> {
        Ok(([127, 0, 0, 1], 1234).into())
    }
    fn try_send(&self, _: &Transmit<'_>) -> io::Result<()> {
        unreachable!()
    }
    fn max_receive_segments(&self) -> usize {
        3
    }
    fn poll_recv(
        &self,
        cx: &mut Context<'_>,
        bufs: &mut [IoSliceMut<'_>],
        metas: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        let next = self.actions.lock().unwrap().poll_recv(cx);
        let Poll::Ready(Some(action)) = next else {
            return Poll::Pending;
        };
        self.calls.fetch_add(1, Ordering::Release);
        match action {
            Action::Error(kind) => Poll::Ready(Err(kind.into())),
            Action::Panic => panic!("injected UDP reader failure"),
            Action::Data(id) => {
                metas[0] = RecvMeta {
                    addr: "[::1]:8008".parse().unwrap(),
                    dst_ip: Some("::1".parse().unwrap()),
                    ecn: Some(quinn::udp::EcnCodepoint::Ce),
                    len: 7,
                    stride: 3,
                };
                bufs[0][..7].copy_from_slice(&[id, 1, 2, id, 3, 4, id]);
                Poll::Ready(Ok(1))
            }
        }
    }
}

struct Pair {
    group: Group,
    mode: UdpIntake,
    inputs: [mpsc::UnboundedSender<Action>; 2],
    readers: [Arc<Scripted>; 2],
}

impl Pair {
    fn new() -> Self {
        let (inputs, readers) = std::array::from_fn::<_, 2, _>(|_| {
            let (tx, rx) = mpsc::unbounded_channel();
            (
                tx,
                Arc::new(Scripted {
                    actions: std::sync::Mutex::new(rx),
                    calls: AtomicUsize::new(0),
                }),
            )
        })
        .into_iter()
        .unzip::<_, _, Vec<_>, Vec<_>>();
        let sockets: Vec<SocketRef> = readers.iter().map(|s| s.clone() as SocketRef).collect();
        let pool = tokio::runtime::Handle::current();
        let mode = UdpIntake::select(&sockets, Some(&pool), true);
        Self {
            group: Group {
                addr: sockets[0].local_addr().unwrap(),
                intake: Some(Intake::new(&sockets, &pool, &mode)),
                sockets,
                cursor: AtomicUsize::new(0),
            },
            mode,
            inputs: inputs.try_into().unwrap(),
            readers: readers.try_into().unwrap(),
        }
    }

    fn send(&self, i: usize, action: Action) {
        self.inputs[i].send(action).unwrap();
    }
    async fn next(&self) -> io::Result<Prepared> {
        timeout(
            Duration::from_secs(1),
            poll_fn(|cx| self.group.poll_prepared(cx).unwrap()),
        )
        .await
        .expect("endpoint was not woken")
    }
    async fn consumed(&self, i: usize, n: usize) {
        timeout(Duration::from_secs(1), async {
            while self.readers[i].calls.load(Ordering::Acquire) < n {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap()
    }
}

#[tokio::test]
async fn one_panicking_reader_wakes_idle_endpoint() {
    let pair = Pair::new();
    let fail = async {
        tokio::task::yield_now().await;
        pair.send(1, Action::Panic)
    };
    let (result, ()) = tokio::join!(pair.next(), fail);
    assert_eq!(result.unwrap_err().kind(), io::ErrorKind::Other);
}

#[tokio::test]
async fn cancelled_reader_is_terminal_even_if_never_polled() {
    let pair = Pair::new();
    pair.group.intake.as_ref().unwrap().workers[0].abort();
    assert_eq!(
        pair.next().await.unwrap_err().kind(),
        io::ErrorKind::BrokenPipe
    );
}

#[tokio::test]
async fn fatal_error_overtakes_full_shared_queue() {
    let pair = Pair::new();
    for _ in 0..5 {
        pair.send(0, Action::Data(1));
    }
    pair.consumed(0, 5).await;
    pair.send(1, Action::Error(io::ErrorKind::PermissionDenied));
    pair.consumed(1, 1).await;
    assert_eq!(
        pair.next().await.unwrap_err().kind(),
        io::ErrorKind::PermissionDenied
    );
}

#[tokio::test]
async fn transient_errors_preserve_gro_and_metadata_across_readers() {
    let pair = Pair::new();
    for (i, kind) in [
        io::ErrorKind::Interrupted,
        io::ErrorKind::ConnectionReset,
        io::ErrorKind::WouldBlock,
    ]
    .into_iter()
    .enumerate()
    {
        let index = i % 2;
        pair.send(index, Action::Error(kind));
        pair.send(index, Action::Data(i as u8));
        let batch = pair.next().await.unwrap();
        assert_eq!(batch.len(), 1);
        let (meta, data) = &batch[0];
        assert_eq!(meta.ecn, Some(quinn::udp::EcnCodepoint::Ce));
        assert_eq!(meta.dst_ip, Some("::1".parse().unwrap()));
        assert_eq!(meta.addr, "[::1]:8008".parse().unwrap());
        assert_eq!((meta.stride, meta.len), (3, 7));
        assert_eq!(&data[..], &[i as u8, 1, 2, i as u8, 3, 4, i as u8]);
    }
}

#[tokio::test]
async fn idle_and_backpressured_readers_release_all_references_on_drop() {
    for slow in [false, true] {
        let pair = Pair::new();
        let monitor = pair.mode.clone();
        let sockets = pair.readers.each_ref().map(Arc::downgrade);
        if slow {
            // Reader zero can fill the whole channel, then each reader
            // blocks with exactly one batch. No more reads while blocked.
            for _ in 0..12 {
                pair.send(0, Action::Data(1));
            }
            pair.consumed(0, 5).await;
            for _ in 0..12 {
                pair.send(1, Action::Data(2));
            }
            pair.consumed(1, 1).await;
            tokio::task::yield_now().await;
            let queue = pair.group.intake.as_ref().unwrap().queue.lock().unwrap();
            assert_eq!(queue.batches.len(), 4);
            assert_eq!(pair.readers[0].calls.load(Ordering::Acquire), 5);
            assert_eq!(pair.readers[1].calls.load(Ordering::Acquire), 1);
        } else {
            tokio::task::yield_now().await;
        }
        assert_eq!(monitor.readers(), 2);
        drop(pair);
        monitor.tasks.close();
        timeout(Duration::from_secs(1), monitor.tasks.wait())
            .await
            .unwrap();
        assert_eq!(monitor.readers(), 0);
        assert!(sockets.iter().all(|s| s.upgrade().is_none()));
        assert_eq!(monitor.failure(), None);
    }
}
