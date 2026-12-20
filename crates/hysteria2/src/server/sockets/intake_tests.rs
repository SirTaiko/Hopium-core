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
        let sockets: Vec<SocketRef> = readers.iter().map(|s| server_socket(s.clone())).collect();
        let pool = tokio::runtime::Handle::current();
        let mode = UdpIntake::select(sockets.len(), Some(4), true);
        Self {
            group: Group {
                addr: sockets[0].local_addr().unwrap(),
                intake: Some(Intake::new(&sockets, &pool, &mode)),
                sockets,
                cursor: AtomicUsize::new(0),
                _pool: None,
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

#[tokio::test]
async fn one_lost_reader_terminates_the_quinn_endpoint() {
    let pair = Pair::new();
    let abort = pair.group.intake.as_ref().unwrap().workers[1].clone();
    let runtime = quinn::default_runtime().unwrap();
    let endpoint = quinn::Endpoint::new_with_abstract_socket(
        Default::default(),
        None,
        Arc::new(pair.group),
        runtime,
    )
    .unwrap();
    tokio::task::yield_now().await;
    abort.abort();
    assert!(
        timeout(Duration::from_secs(1), endpoint.accept())
            .await
            .unwrap()
            .is_none()
    );
    assert_eq!(pair.mode.failure(), Some(io::ErrorKind::BrokenPipe));
    drop(endpoint);
    pair.mode.tasks.close();
    timeout(Duration::from_secs(1), pair.mode.tasks.wait())
        .await
        .unwrap();
    assert_eq!(pair.mode.readers(), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn real_dual_stack_readers_preserve_addresses_ecn_and_datagram_boundaries() -> io::Result<()>
{
    let runtime = quinn::default_runtime().unwrap();
    let pool = tokio::runtime::Handle::current();
    let receiver = UdpReceiver::new()?;
    for host in ["127.0.0.1:0", "[::1]:0"] {
        let local: SocketAddr = host.parse().unwrap();
        let (socket, mode) = group(
            local,
            4,
            Buffers::default(),
            runtime.as_ref(),
            Some((pool.metrics().num_workers(), &receiver)),
            true,
        )?;
        assert_eq!((mode.sockets(), mode.readers()), (4, 4));
        let peer = UdpSocket::bind(local)?;
        let raw = socket2::SockRef::from(&peer);
        if local.is_ipv4() {
            raw.set_tos_v4(0x02)?;
        } else {
            raw.set_tclass_v6(0x02)?;
        }
        let expected = [vec![1; 73], vec![2; 73], vec![3; 21]];
        for bytes in &expected {
            peer.send_to(bytes, socket.local_addr()?)?;
        }
        let mut got = Vec::new();
        while got.len() < expected.len() {
            let batch = timeout(
                Duration::from_secs(1),
                poll_fn(|cx| socket.poll_prepared(cx).unwrap()),
            )
            .await??;
            for (meta, data) in batch {
                assert_eq!(meta.addr, peer.local_addr()?);
                assert_eq!(meta.dst_ip, Some(local.ip()));
                assert_eq!(meta.ecn, Some(quinn::udp::EcnCodepoint::Ect0));
                assert_eq!(meta.len, data.len());
                got.extend(data.chunks(meta.stride).map(<[u8]>::to_vec));
            }
        }
        assert_eq!(got, expected);
        let addr = socket.local_addr()?;
        drop(socket);
        mode.tasks.close();
        timeout(Duration::from_secs(1), mode.tasks.wait()).await?;
        assert_eq!(mode.readers(), 0);
        drop(UdpSocket::bind(addr)?);
    }
    Ok(())
}

// The kernel does not promise that rebinding the source changes the
// SO_REUSEPORT hash. Force a switch between two real receive descriptors
// by addressing them individually behind a single opaque UDP relay.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn one_quic_stream_crosses_two_selected_receive_descriptors() {
    timeout(Duration::from_secs(5), async {
        let runtime = quinn::default_runtime().unwrap();
        let pool = tokio::runtime::Handle::current();
        let local: SocketAddr = "127.0.0.1:0".parse().unwrap();
        let sockets: Vec<_> = (0..2)
            .map(|id| {
                wrap(
                    UdpSocket::bind(local).unwrap(),
                    runtime.as_ref(),
                    Buffers::default(),
                    id,
                )
                .unwrap()
            })
            .collect();
        let ports = [
            sockets[0].local_addr().unwrap(),
            sockets[1].local_addr().unwrap(),
        ];
        assert_ne!(ports[0], ports[1]);
        let mode = UdpIntake::select(sockets.len(), Some(4), true);
        let group = Group {
            intake: Some(Intake::new(&sockets, &pool, &mode)),
            sockets,
            cursor: AtomicUsize::new(0),
            _pool: None,
            addr: ports[0],
        };
        assert_eq!(mode.readers(), 2);
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()]).unwrap();
        let key = rustls::pki_types::PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der());
        let cert = rustls::pki_types::CertificateDer::from(cert.cert);
        let mut roots = rustls::RootCertStore::empty();
        roots.add(cert.clone()).unwrap();
        let cfg = quinn::ServerConfig::with_single_cert(vec![cert], key.into()).unwrap();
        let server = quinn::Endpoint::new_with_abstract_socket(
            Default::default(),
            Some(cfg),
            Arc::new(group),
            runtime,
        )
        .unwrap();
        let mut client = quinn::Endpoint::client(local).unwrap();
        client.set_default_client_config(
            quinn::ClientConfig::with_root_certificates(Arc::new(roots)).unwrap(),
        );
        let source = client.local_addr().unwrap();
        let relay = tokio::net::UdpSocket::bind(local).await.unwrap();
        let front = relay.local_addr().unwrap();
        let select = Arc::new(AtomicUsize::new(0));
        let route = select.clone();
        let forwarding = tokio::spawn(async move {
            let mut packet = vec![0; 65536];
            loop {
                let (size, from) = relay.recv_from(&mut packet).await.unwrap();
                let dst = if from == source {
                    ports[route.load(Ordering::Acquire)]
                } else {
                    assert!(ports.contains(&from));
                    source
                };
                relay.send_to(&packet[..size], dst).await.unwrap();
            }
        });
        let (a, b) = tokio::join!(client.connect(front, "localhost").unwrap(), async {
            server.accept().await.unwrap().await
        });
        let (a, b) = (a.unwrap(), b.unwrap());
        let (mut send, mut reply) = a.open_bi().await.unwrap();
        send.write_all(&[0]).await.unwrap();
        let (mut back, mut receive) = b.accept_bi().await.unwrap();
        receive.read_exact(&mut [0]).await.unwrap();
        for i in [0, 1, 0, 1] {
            select.store(i, Ordering::Release);
            let bytes = vec![i as u8; 32768];
            let mut data = vec![0; bytes.len()];
            send.write_all(&bytes).await.unwrap();
            receive.read_exact(&mut data).await.unwrap();
            assert_eq!(data, bytes);
            back.write_all(&data).await.unwrap();
            data.fill(99);
            reply.read_exact(&mut data).await.unwrap();
            assert_eq!(data, bytes);
        }
        assert_eq!(server.stats().accepted_handshakes, 1);
        assert!(a.close_reason().is_none() && b.close_reason().is_none());
        forwarding.abort();
    })
    .await
    .unwrap();
}

// Isolate the same scheduling dependency as a burst of simultaneous
// handshakes. All application workers are busy. The endpoint remains free.
#[test]
fn ready_udp_is_serviced_while_the_application_pool_is_busy() -> io::Result<()> {
    check_reader_isolation(false)
}

#[test]
fn readiness_is_delivered_while_the_endpoint_worker_is_busy() -> io::Result<()> {
    check_reader_isolation(true)
}

fn check_reader_isolation(block_endpoint: bool) -> io::Result<()> {
    use std::sync::mpsc;
    let app = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(4)
        .enable_all()
        .build()?;
    let receiver = UdpReceiver::new()?;
    let (sender, ready) = mpsc::channel();
    let mut release = Vec::new();
    let _context = receiver.enter();
    let dispatch = tokio::runtime::Handle::current();
    let (busy, free) = if block_endpoint {
        (&dispatch, app.handle())
    } else {
        (app.handle(), &dispatch)
    };
    let runtime = quinn::default_runtime().unwrap();
    let (socket, mode) = bind(
        ([127, 0, 0, 1], 0).into(),
        4,
        Buffers::default(),
        runtime.as_ref(),
        Some((app.metrics().num_workers(), &receiver)),
        true,
    )?;
    assert_eq!(mode.readers(), 4);
    let peer = UdpSocket::bind("127.0.0.1:0")?;
    let (send, recv) = mpsc::channel();
    let addr = socket.local_addr()?;
    free.spawn(async move {
        for _ in 0..2 {
            let packet = poll_fn(|cx| socket.poll_prepared(cx).unwrap()).await;
            if send.send(packet).is_err() {
                break;
            }
        }
    });
    let exchange = || -> io::Result<()> {
        peer.send_to(b"ready", addr)?;
        let batch = recv
            .recv_timeout(Duration::from_millis(500))
            .map_err(|_| io::ErrorKind::TimedOut)??;
        assert_eq!(&batch[0].1[..], b"ready");
        Ok(())
    };
    exchange()?;
    for _ in 0..busy.metrics().num_workers() {
        let (tx, rx) = mpsc::channel::<()>();
        release.push(tx);
        let sender = sender.clone();
        busy.spawn(async move {
            sender.send(()).unwrap();
            let _ = rx.recv_timeout(Duration::from_secs(3));
        });
    }
    for _ in 0..release.len() {
        ready.recv_timeout(Duration::from_secs(2)).unwrap();
    }
    let result = exchange();
    drop(release);
    result
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn failed_reader_pool_keeps_a_working_ordinary_group() -> io::Result<()> {
    let receiver = UdpReceiver::new()?;
    receiver
        .readers
        .set(Err(io::ErrorKind::OutOfMemory.into()))
        .unwrap();
    let runtime = quinn::default_runtime().unwrap();
    let (socket, mode) = bind(
        ([127, 0, 0, 1], 0).into(),
        2,
        Buffers::default(),
        runtime.as_ref(),
        Some((4, &receiver)),
        true,
    )?;
    assert_eq!(mode.fallback(), Some("reader pool unavailable"));
    assert_eq!(mode.readers(), 0);
    let peer = UdpSocket::bind("127.0.0.1:0")?;
    peer.send_to(b"direct", socket.local_addr()?)?;
    let mut data = [0u8; 32];
    let mut meta = [RecvMeta::default()];
    timeout(
        Duration::from_secs(1),
        poll_fn(|cx| {
            assert!(socket.poll_prepared(cx).is_none());
            socket.poll_recv(cx, &mut [IoSliceMut::new(&mut data)], &mut meta)
        }),
    )
    .await??;
    assert_eq!(&data[..meta[0].len], b"direct");
    Ok(())
}

// The accept task can release the last dispatcher reference just before
// Quinn finishes its final socket poll. The group still owns its readers.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn dropping_dispatcher_does_not_report_spurious_reader_loss() -> io::Result<()> {
    let receiver = UdpReceiver::new()?;
    let runtime = quinn::default_runtime().unwrap();
    let (socket, mode) = bind(
        ([127, 0, 0, 1], 0).into(),
        2,
        Buffers::default(),
        runtime.as_ref(),
        Some((4, &receiver)),
        true,
    )?;
    let addr = socket.local_addr()?;
    drop(receiver);
    let peer = UdpSocket::bind("127.0.0.1:0")?;
    peer.send_to(b"last", addr)?;
    let batch = timeout(
        Duration::from_secs(1),
        poll_fn(|cx| socket.poll_prepared(cx).unwrap()),
    )
    .await??;
    assert_eq!(&batch[0].1[..], b"last");
    assert_eq!(mode.failure(), None);
    drop(socket);
    mode.tasks.close();
    timeout(Duration::from_secs(1), mode.tasks.wait()).await?;
    assert_eq!(mode.readers(), 0);
    drop(UdpSocket::bind(addr)?);
    Ok(())
}

#[tokio::test]
async fn ordinary_read_survives_peer_refusal_and_still_reports_fatal_errors() {
    let mut pair = Pair::new();
    drop(pair.group.intake.take());
    pair.mode.tasks.close();
    pair.mode.tasks.wait().await;
    pair.send(0, Action::Error(io::ErrorKind::ConnectionRefused));
    pair.send(0, Action::Data(37));
    let mut data = [0; 8];
    let mut meta = [RecvMeta::default()];
    let read = poll_fn(|cx| {
        pair.group
            .poll_recv(cx, &mut [IoSliceMut::new(&mut data)], &mut meta)
    });
    assert_eq!(
        timeout(Duration::from_secs(1), read)
            .await
            .unwrap()
            .unwrap(),
        1
    );
    assert_eq!((data[0], meta[0].len, meta[0].stride), (37, 7, 3));
    pair.send(1, Action::Error(io::ErrorKind::PermissionDenied));
    let read = poll_fn(|cx| {
        pair.group
            .poll_recv(cx, &mut [IoSliceMut::new(&mut data)], &mut meta)
    });
    assert_eq!(
        timeout(Duration::from_secs(1), read)
            .await
            .unwrap()
            .unwrap_err()
            .kind(),
        io::ErrorKind::PermissionDenied
    );
}

#[tokio::test]
async fn parallel_read_survives_peer_refusal_with_a_full_queue() {
    let pair = Pair::new();
    for i in 0..5 {
        pair.send(0, Action::Data(i));
    }
    pair.consumed(0, 5).await;
    pair.send(1, Action::Error(io::ErrorKind::ConnectionRefused));
    pair.send(1, Action::Data(37));
    pair.consumed(1, 2).await;
    let mut got = Vec::new();
    for _ in 0..6 {
        got.push(pair.next().await.unwrap()[0].1[0]);
    }
    got.sort_unstable();
    assert_eq!(got, [0, 1, 2, 3, 4, 37]);
    assert_eq!(pair.mode.failure(), None);
}

#[tokio::test(start_paused = true)]
async fn refusal_storm_parks_only_the_affected_descriptor() {
    for parallel in [false, true] {
        let mut pair = Pair::new();
        if !parallel {
            drop(pair.group.intake.take());
            pair.mode.tasks.close();
            pair.mode.tasks.wait().await;
        }
        for _ in 0..16 {
            pair.send(0, Action::Error(io::ErrorKind::ConnectionRefused));
        }
        pair.send(0, Action::Data(1));
        pair.send(1, Action::Data(2));
        let next = || async {
            if parallel {
                pair.next().await.unwrap()[0].1[0]
            } else {
                let mut data = [0; 8];
                let mut meta = [RecvMeta::default()];
                poll_fn(|cx| {
                    pair.group
                        .poll_recv(cx, &mut [IoSliceMut::new(&mut data)], &mut meta)
                })
                .await
                .unwrap();
                data[0]
            }
        };
        let start = tokio::time::Instant::now();
        assert_eq!(next().await, 2);
        // No timer can advance while this task is runnable.
        for _ in 0..32 {
            tokio::task::yield_now().await;
        }
        assert!(pair.readers[0].calls.load(Ordering::Acquire) <= 2);
        assert_eq!(next().await, 1);
        assert!(start.elapsed() >= Duration::from_millis(8));
        assert_eq!(pair.mode.failure(), None);
    }
}

#[tokio::test(start_paused = true)]
async fn cancellation_interrupts_peer_error_backoff() {
    let pair = Pair::new();
    for _ in 0..16 {
        pair.send(0, Action::Error(io::ErrorKind::ConnectionRefused));
    }
    for _ in 0..16 {
        tokio::task::yield_now().await;
    }
    assert_eq!(pair.readers[0].calls.load(Ordering::Acquire), 2);
    let monitor = pair.mode.clone();
    let start = tokio::time::Instant::now();
    drop(pair);
    monitor.tasks.close();
    monitor.tasks.wait().await;
    assert_eq!(start.elapsed(), Duration::ZERO);
    assert_eq!(monitor.readers(), 0);
    assert_eq!(monitor.failure(), None);
}
