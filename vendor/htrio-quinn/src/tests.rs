#![cfg(any(feature = "rustls-aws-lc-rs", feature = "rustls-ring"))]

#[cfg(all(feature = "rustls-aws-lc-rs", not(feature = "rustls-ring")))]
use rustls::crypto::aws_lc_rs::default_provider;
#[cfg(feature = "rustls-ring")]
use rustls::crypto::ring::default_provider;

use std::{
    convert::TryInto,
    future::Future,
    io::{self, IoSliceMut},
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket},
    pin::{Pin, pin},
    str,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    task::{Context, Poll, RawWaker, RawWakerVTable, Waker},
};

use crate::runtime::TokioRuntime;
use crate::{Duration, Instant};
use bytes::Bytes;
use proto::{RandomConnectionIdGenerator, crypto::rustls::QuicClientConfig};
use rand::{Rng, SeedableRng, rngs::StdRng};
use rustls::{
    RootCertStore,
    pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer},
};
use tokio::time::{sleep, timeout};
use tokio::{
    join,
    runtime::{Builder, Runtime},
};
use tracing::{error_span, info};
use tracing_futures::Instrument as _;
use tracing_subscriber::EnvFilter;

use super::{
    AsyncUdpSocket, ClientConfig, Endpoint, EndpointConfig, RecvStream, SendStream,
    TransportConfig, UdpPoller,
};

#[test]
fn handshake_timeout() {
    let _guard = subscribe();
    let runtime = rt_threaded();
    let client = {
        let _guard = runtime.enter();
        Endpoint::client(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)).unwrap()
    };

    // Avoid NoRootAnchors error
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let mut roots = RootCertStore::empty();
    roots.add(cert.cert.into()).unwrap();

    let mut client_config = crate::ClientConfig::with_root_certificates(Arc::new(roots)).unwrap();
    const IDLE_TIMEOUT: Duration = Duration::from_millis(500);
    let mut transport_config = crate::TransportConfig::default();
    transport_config
        .max_idle_timeout(Some(IDLE_TIMEOUT.try_into().unwrap()))
        .initial_rtt(Duration::from_millis(10));
    client_config.transport_config(Arc::new(transport_config));

    let start = Instant::now();
    runtime.block_on(async move {
        match client
            .connect_with(
                client_config,
                SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 1),
                "localhost",
            )
            .unwrap()
            .await
        {
            Err(crate::ConnectionError::TimedOut) => {}
            Err(e) => panic!("unexpected error: {e:?}"),
            Ok(_) => panic!("unexpected success"),
        }
    });
    let dt = start.elapsed();
    assert!(dt > IDLE_TIMEOUT && dt < 2 * IDLE_TIMEOUT);
}

#[tokio::test]
async fn close_endpoint() {
    let _guard = subscribe();

    // Avoid NoRootAnchors error
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let mut roots = RootCertStore::empty();
    roots.add(cert.cert.into()).unwrap();

    let mut endpoint =
        Endpoint::client(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)).unwrap();
    endpoint
        .set_default_client_config(ClientConfig::with_root_certificates(Arc::new(roots)).unwrap());

    let conn = endpoint
        .connect(
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 1234),
            "localhost",
        )
        .unwrap();

    tokio::spawn(async move {
        let _ = conn.await;
    });

    let conn = endpoint
        .connect(
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 1234),
            "localhost",
        )
        .unwrap();
    endpoint.close(0u32.into(), &[]);
    match conn.await {
        Err(crate::ConnectionError::LocallyClosed) => (),
        Err(e) => panic!("unexpected error: {e}"),
        Ok(_) => {
            panic!("unexpected success");
        }
    }
}

#[test]
fn local_addr() {
    let socket = UdpSocket::bind((Ipv6Addr::LOCALHOST, 0)).unwrap();
    let addr = socket.local_addr().unwrap();
    let runtime = rt_basic();
    let ep = {
        let _guard = runtime.enter();
        Endpoint::new(Default::default(), None, socket, Arc::new(TokioRuntime)).unwrap()
    };
    assert_eq!(
        addr,
        ep.local_addr()
            .expect("Could not obtain our local endpoint")
    );
}

#[test]
fn read_after_close() {
    let _guard = subscribe();
    let runtime = rt_basic();
    let endpoint = {
        let _guard = runtime.enter();
        endpoint()
    };

    const MSG: &[u8] = b"goodbye!";
    let endpoint2 = endpoint.clone();
    runtime.spawn(async move {
        let new_conn = endpoint2
            .accept()
            .await
            .expect("endpoint")
            .await
            .expect("connection");
        let mut s = new_conn.open_uni().await.unwrap();
        s.write_all(MSG).await.unwrap();
        s.finish().unwrap();
        // Wait for the stream to be closed, one way or another.
        _ = s.stopped().await;
    });
    runtime.block_on(async move {
        let new_conn = endpoint
            .connect(endpoint.local_addr().unwrap(), "localhost")
            .unwrap()
            .await
            .expect("connect");
        sleep(Duration::from_millis(100)).await;
        let mut stream = new_conn.accept_uni().await.expect("incoming streams");
        let msg = stream.read_to_end(usize::MAX).await.expect("read_to_end");
        assert_eq!(msg, MSG);
    });
}

#[test]
fn export_keying_material() {
    let _guard = subscribe();
    let runtime = rt_basic();
    let endpoint = {
        let _guard = runtime.enter();
        endpoint()
    };

    runtime.block_on(async move {
        let outgoing_conn_fut = tokio::spawn({
            let endpoint = endpoint.clone();
            async move {
                endpoint
                    .connect(endpoint.local_addr().unwrap(), "localhost")
                    .unwrap()
                    .await
                    .expect("connect")
            }
        });
        let incoming_conn_fut = tokio::spawn({
            let endpoint = endpoint.clone();
            async move {
                endpoint
                    .accept()
                    .await
                    .expect("endpoint")
                    .await
                    .expect("connection")
            }
        });
        let outgoing_conn = outgoing_conn_fut.await.unwrap();
        let incoming_conn = incoming_conn_fut.await.unwrap();
        let mut i_buf = [0u8; 64];
        incoming_conn
            .export_keying_material(&mut i_buf, b"asdf", b"qwer")
            .unwrap();
        let mut o_buf = [0u8; 64];
        outgoing_conn
            .export_keying_material(&mut o_buf, b"asdf", b"qwer")
            .unwrap();
        assert_eq!(&i_buf[..], &o_buf[..]);
    });
}

#[tokio::test]
async fn ip_blocking() {
    let _guard = subscribe();
    let endpoint_factory = EndpointFactory::new();
    let client_1 = endpoint_factory.endpoint();
    let client_1_addr = client_1.local_addr().unwrap();
    let client_2 = endpoint_factory.endpoint();
    let server = endpoint_factory.endpoint();
    let server_addr = server.local_addr().unwrap();
    let server_task = tokio::spawn(async move {
        loop {
            let accepting = server.accept().await.unwrap();
            if accepting.remote_address() == client_1_addr {
                accepting.refuse();
            } else if accepting.remote_address_validated() {
                accepting.await.expect("connection");
            } else {
                accepting.retry().unwrap();
            }
        }
    });
    tokio::join!(
        async move {
            let e = client_1
                .connect(server_addr, "localhost")
                .unwrap()
                .await
                .expect_err("server should have blocked this");
            assert!(
                matches!(e, crate::ConnectionError::ConnectionClosed(_)),
                "wrong error"
            );
        },
        async move {
            client_2
                .connect(server_addr, "localhost")
                .unwrap()
                .await
                .expect("connect");
        }
    );
    server_task.abort();
}

/// Construct an endpoint suitable for connecting to itself
pub(super) fn endpoint() -> Endpoint {
    EndpointFactory::new().endpoint()
}

fn endpoint_with_config(transport_config: TransportConfig) -> Endpoint {
    EndpointFactory::new().endpoint_with_config(transport_config)
}

/// Constructs endpoints suitable for connecting to themselves and each other
struct EndpointFactory {
    cert: rcgen::CertifiedKey<rcgen::KeyPair>,
    endpoint_config: EndpointConfig,
}

impl EndpointFactory {
    fn new() -> Self {
        Self {
            cert: rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap(),
            endpoint_config: EndpointConfig::default(),
        }
    }

    fn endpoint(&self) -> Endpoint {
        self.endpoint_with_config(TransportConfig::default())
    }

    fn endpoint_with_config(&self, transport_config: TransportConfig) -> Endpoint {
        let key = PrivateKeyDer::Pkcs8(self.cert.signing_key.serialize_der().into());
        let transport_config = Arc::new(transport_config);
        let mut server_config =
            crate::ServerConfig::with_single_cert(vec![self.cert.cert.der().clone()], key).unwrap();
        server_config.transport_config(transport_config.clone());

        let mut roots = rustls::RootCertStore::empty();
        roots.add(self.cert.cert.der().clone()).unwrap();
        let mut endpoint = Endpoint::new(
            self.endpoint_config.clone(),
            Some(server_config),
            UdpSocket::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)).unwrap(),
            Arc::new(TokioRuntime),
        )
        .unwrap();
        let mut client_config = ClientConfig::with_root_certificates(Arc::new(roots)).unwrap();
        client_config.transport_config(transport_config);
        endpoint.set_default_client_config(client_config);

        endpoint
    }
}

#[tokio::test]
async fn close_refuses_queued_incoming() {
    let _guard = subscribe();
    let factory = EndpointFactory::new();
    let server = factory.endpoint();
    let server_addr = server.local_addr().unwrap();
    const TIMEOUT: Duration = Duration::from_secs(5);
    let client_without_retransmits = || {
        let mut transport = TransportConfig::default();
        transport.initial_rtt(2 * TIMEOUT);
        factory.endpoint_with_config(transport)
    };
    let clients = [client_without_retransmits(), client_without_retransmits()];
    let attempts = clients
        .iter()
        .map(|client| client.connect(server_addr, "localhost").unwrap())
        .collect::<Vec<_>>();

    timeout(TIMEOUT, async {
        while server.incoming_len() < clients.len() {
            sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("connection attempts should be queued");

    server.close(0u32.into(), b"closing");
    assert!(
        timeout(TIMEOUT, server.accept())
            .await
            .expect("accept should not hang after close")
            .is_none()
    );
    for attempt in attempts {
        match timeout(TIMEOUT, attempt)
            .await
            .expect("queued attempt should be refused by close()")
        {
            Err(crate::ConnectionError::ConnectionClosed(close)) => {
                assert_eq!(
                    close.error_code,
                    proto::TransportErrorCode::CONNECTION_REFUSED
                );
            }
            other => panic!("expected CONNECTION_REFUSED, got {other:?}"),
        }
    }
    assert_eq!(server.stats().refused_handshakes, clients.len() as u64);

    server.close(0u32.into(), b"closing");
    assert_eq!(server.stats().refused_handshakes, clients.len() as u64);
    server.wait_idle().await;
}

#[tokio::test]
async fn zero_rtt() {
    let _guard = subscribe();
    let endpoint = endpoint();

    const MSG0: &[u8] = b"zero";
    const MSG1: &[u8] = b"one";
    let endpoint2 = endpoint.clone();
    tokio::spawn(async move {
        for _ in 0..2 {
            let incoming = endpoint2.accept().await.unwrap().accept().unwrap();
            let (connection, established) = incoming.into_0rtt().unwrap_or_else(|_| unreachable!());
            let c = connection.clone();
            tokio::spawn(async move {
                while let Ok(mut x) = c.accept_uni().await {
                    let msg = x.read_to_end(usize::MAX).await.unwrap();
                    assert_eq!(msg, MSG0);
                }
            });
            info!("sending 0.5-RTT");
            let mut s = connection.open_uni().await.expect("open_uni");
            s.write_all(MSG0).await.expect("write");
            s.finish().unwrap();
            established.await;
            info!("sending 1-RTT");
            let mut s = connection.open_uni().await.expect("open_uni");
            s.write_all(MSG1).await.expect("write");
            // The peer might close the connection before ACKing
            let _ = s.finish();
        }
    });

    let connection = endpoint
        .connect(endpoint.local_addr().unwrap(), "localhost")
        .unwrap()
        .into_0rtt()
        .err()
        .expect("0-RTT succeeded without keys")
        .await
        .expect("connect");

    {
        let mut stream = connection.accept_uni().await.expect("incoming streams");
        let msg = stream.read_to_end(usize::MAX).await.expect("read_to_end");
        assert_eq!(msg, MSG0);
        // Read a 1-RTT message to ensure the handshake completes fully, allowing the server's
        // NewSessionTicket frame to be received.
        let mut stream = connection.accept_uni().await.expect("incoming streams");
        let msg = stream.read_to_end(usize::MAX).await.expect("read_to_end");
        assert_eq!(msg, MSG1);
        drop(connection);
    }

    info!("initial connection complete");

    let (connection, zero_rtt) = endpoint
        .connect(endpoint.local_addr().unwrap(), "localhost")
        .unwrap()
        .into_0rtt()
        .unwrap_or_else(|_| panic!("missing 0-RTT keys"));
    // Send something ASAP to use 0-RTT
    let c = connection.clone();
    tokio::spawn(async move {
        let mut s = c.open_uni().await.expect("0-RTT open uni");
        info!("sending 0-RTT");
        s.write_all(MSG0).await.expect("0-RTT write");
        s.finish().unwrap();
    });

    let mut stream = connection.accept_uni().await.expect("incoming streams");
    let msg = stream.read_to_end(usize::MAX).await.expect("read_to_end");
    assert_eq!(msg, MSG0);
    assert!(zero_rtt.await);

    drop((stream, connection));

    endpoint.wait_idle().await;
}

#[test]
#[cfg_attr(
    any(target_os = "solaris", target_os = "illumos"),
    ignore = "Fails on Solaris and Illumos"
)]
fn echo_v6() {
    run_echo(EchoArgs {
        client_addr: SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0),
        server_addr: SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 0),
        nr_streams: 1,
        stream_size: 10 * 1024,
        receive_window: None,
        stream_receive_window: None,
    });
}

#[test]
#[cfg_attr(target_os = "solaris", ignore = "Sometimes hangs in poll() on Solaris")]
fn echo_v4() {
    run_echo(EchoArgs {
        client_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
        server_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
        nr_streams: 1,
        stream_size: 10 * 1024,
        receive_window: None,
        stream_receive_window: None,
    });
}

#[test]
#[cfg_attr(target_os = "solaris", ignore = "Hangs in poll() on Solaris")]
fn echo_dualstack() {
    run_echo(EchoArgs {
        client_addr: SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0),
        server_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
        nr_streams: 1,
        stream_size: 10 * 1024,
        receive_window: None,
        stream_receive_window: None,
    });
}

#[test]
#[ignore]
#[cfg_attr(target_os = "solaris", ignore = "Hangs in poll() on Solaris")]
fn stress_receive_window() {
    run_echo(EchoArgs {
        client_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
        server_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
        nr_streams: 50,
        stream_size: 25 * 1024 + 11,
        receive_window: Some(37),
        stream_receive_window: Some(100 * 1024 * 1024),
    });
}

#[test]
#[ignore]
#[cfg_attr(target_os = "solaris", ignore = "Hangs in poll() on Solaris")]
fn stress_stream_receive_window() {
    // Note that there is no point in running this with too many streams,
    // since the window is only active within a stream.
    run_echo(EchoArgs {
        client_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
        server_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
        nr_streams: 2,
        stream_size: 250 * 1024 + 11,
        receive_window: Some(100 * 1024 * 1024),
        stream_receive_window: Some(37),
    });
}

#[test]
#[ignore]
#[cfg_attr(target_os = "solaris", ignore = "Hangs in poll() on Solaris")]
fn stress_both_windows() {
    run_echo(EchoArgs {
        client_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
        server_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
        nr_streams: 50,
        stream_size: 25 * 1024 + 11,
        receive_window: Some(37),
        stream_receive_window: Some(37),
    });
}

fn run_echo(args: EchoArgs) {
    let _guard = subscribe();
    let runtime = rt_basic();
    let handle = {
        // Use small receive windows
        let mut transport_config = TransportConfig::default();
        if let Some(receive_window) = args.receive_window {
            transport_config.receive_window(receive_window.try_into().unwrap());
        }
        if let Some(stream_receive_window) = args.stream_receive_window {
            transport_config.stream_receive_window(stream_receive_window.try_into().unwrap());
        }
        transport_config.max_concurrent_bidi_streams(1_u8.into());
        transport_config.max_concurrent_uni_streams(1_u8.into());
        let transport_config = Arc::new(transport_config);

        // We don't use the `endpoint` helper here because we want two different endpoints with
        // different addresses.
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let key = PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der());
        let cert = CertificateDer::from(cert.cert);
        let mut server_config =
            crate::ServerConfig::with_single_cert(vec![cert.clone()], key.into()).unwrap();

        server_config.transport = transport_config.clone();
        let server_sock = UdpSocket::bind(args.server_addr).unwrap();
        let server_addr = server_sock.local_addr().unwrap();
        let server = {
            let _guard = runtime.enter();
            let _guard = error_span!("server").entered();
            Endpoint::new(
                Default::default(),
                Some(server_config),
                server_sock,
                Arc::new(TokioRuntime),
            )
            .unwrap()
        };

        let mut roots = rustls::RootCertStore::empty();
        roots.add(cert).unwrap();
        let mut client_crypto =
            rustls::ClientConfig::builder_with_provider(default_provider().into())
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_root_certificates(roots)
                .with_no_client_auth();
        client_crypto.key_log = Arc::new(rustls::KeyLogFile::new());

        let mut client = {
            let _guard = runtime.enter();
            let _guard = error_span!("client").entered();
            Endpoint::client(args.client_addr).unwrap()
        };
        let mut client_config =
            ClientConfig::new(Arc::new(QuicClientConfig::try_from(client_crypto).unwrap()));
        client_config.transport_config(transport_config);
        client.set_default_client_config(client_config);

        let handle = runtime.spawn(async move {
            let incoming = server.accept().await.unwrap();

            // Note for anyone modifying the platform support in this test:
            // If `local_ip` gets available on additional platforms - which
            // requires modifying this test - please update the list of supported
            // platforms in the doc comment of `quinn_udp::RecvMeta::dst_ip`.
            if cfg!(target_os = "linux")
                || cfg!(target_os = "android")
                || cfg!(target_os = "freebsd")
                || cfg!(target_os = "openbsd")
                || cfg!(target_os = "netbsd")
                || cfg!(target_os = "macos")
                || cfg!(target_os = "windows")
            {
                let local_ip = incoming.local_ip().expect("Local IP must be available");
                assert!(local_ip.is_loopback());
            } else {
                assert_eq!(None, incoming.local_ip());
            }

            let new_conn = incoming.await.unwrap();
            tokio::spawn(async move {
                while let Ok(stream) = new_conn.accept_bi().await {
                    tokio::spawn(echo(stream));
                }
            });
            server.wait_idle().await;
        });

        info!("connecting from {} to {}", args.client_addr, server_addr);
        runtime.block_on(
            async move {
                let new_conn = client
                    .connect(server_addr, "localhost")
                    .unwrap()
                    .await
                    .expect("connect");

                /// This is just an arbitrary number to generate deterministic test data
                const SEED: u64 = 0x12345678;

                for i in 0..args.nr_streams {
                    println!("Opening stream {i}");
                    let (mut send, mut recv) = new_conn.open_bi().await.expect("stream open");
                    let msg = gen_data(args.stream_size, SEED);

                    let send_task = async {
                        send.write_all(&msg).await.expect("write");
                        send.finish().unwrap();
                    };
                    let recv_task = async { recv.read_to_end(usize::MAX).await.expect("read") };

                    let (_, data) = tokio::join!(send_task, recv_task);

                    assert_eq!(data[..], msg[..], "Data mismatch");
                }
                new_conn.close(0u32.into(), b"done");
                client.wait_idle().await;
            }
            .instrument(error_span!("client")),
        );
        handle
    };
    runtime.block_on(handle).unwrap();
}

struct EchoArgs {
    client_addr: SocketAddr,
    server_addr: SocketAddr,
    nr_streams: usize,
    stream_size: usize,
    receive_window: Option<u64>,
    stream_receive_window: Option<u64>,
}

async fn echo((mut send, mut recv): (SendStream, RecvStream)) {
    loop {
        // These are 32 buffers, for reading approximately 32kB at once
        #[rustfmt::skip]
        let mut bufs = [
            Bytes::new(), Bytes::new(), Bytes::new(), Bytes::new(),
            Bytes::new(), Bytes::new(), Bytes::new(), Bytes::new(),
            Bytes::new(), Bytes::new(), Bytes::new(), Bytes::new(),
            Bytes::new(), Bytes::new(), Bytes::new(), Bytes::new(),
            Bytes::new(), Bytes::new(), Bytes::new(), Bytes::new(),
            Bytes::new(), Bytes::new(), Bytes::new(), Bytes::new(),
            Bytes::new(), Bytes::new(), Bytes::new(), Bytes::new(),
            Bytes::new(), Bytes::new(), Bytes::new(), Bytes::new(),
        ];

        match recv.read_chunks(&mut bufs).await.expect("read chunks") {
            Some(n) => {
                send.write_all_chunks(&mut bufs[..n])
                    .await
                    .expect("write chunks");
            }
            None => break,
        }
    }

    let _ = send.finish();
}

fn gen_data(size: usize, seed: u64) -> Vec<u8> {
    let mut rng: StdRng = SeedableRng::seed_from_u64(seed);
    let mut buf = vec![0; size];
    rng.fill_bytes(&mut buf);
    buf
}

fn subscribe() -> tracing::subscriber::DefaultGuard {
    let sub = tracing_subscriber::FmtSubscriber::builder()
        .with_env_filter(EnvFilter::from_default_env())
        .with_writer(|| TestWriter)
        .finish();
    tracing::subscriber::set_default(sub)
}

struct TestWriter;

impl std::io::Write for TestWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        print!(
            "{}",
            str::from_utf8(buf).expect("tried to log invalid UTF-8")
        );
        Ok(buf.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        io::stdout().flush()
    }
}

fn rt_basic() -> Runtime {
    Builder::new_current_thread().enable_all().build().unwrap()
}

fn rt_threaded() -> Runtime {
    Builder::new_multi_thread().enable_all().build().unwrap()
}

#[derive(Debug)]
struct ReceiveCapacitySocket {
    segments: usize,
    capacity: AtomicUsize,
    observed: tokio::sync::Notify,
}

impl ReceiveCapacitySocket {
    fn new(segments: usize) -> Arc<Self> {
        Arc::new(Self {
            segments,
            capacity: AtomicUsize::new(0),
            observed: tokio::sync::Notify::new(),
        })
    }

    async fn capacity(&self) -> usize {
        timeout(Duration::from_secs(5), async {
            loop {
                let observed = self.observed.notified();
                let capacity = self.capacity.load(Ordering::Relaxed);
                if capacity != 0 {
                    return capacity;
                }
                observed.await;
            }
        })
        .await
        .expect("endpoint did not poll its receive socket")
    }
}

impl AsyncUdpSocket for ReceiveCapacitySocket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        Box::pin(ReceiveCapacityPoller)
    }

    fn try_send(&self, _: &udp::Transmit<'_>) -> io::Result<()> {
        Ok(())
    }

    fn poll_recv(
        &self,
        _: &mut Context<'_>,
        bufs: &mut [IoSliceMut<'_>],
        _: &mut [udp::RecvMeta],
    ) -> Poll<io::Result<usize>> {
        self.capacity.store(bufs[0].len(), Ordering::Relaxed);
        self.observed.notify_one();
        Poll::Pending
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        Ok(SocketAddr::new(Ipv4Addr::LOCALHOST.into(), 4433))
    }

    fn max_receive_segments(&self) -> usize {
        self.segments
    }
}

#[derive(Debug)]
struct ReceiveCapacityPoller;

impl UdpPoller for ReceiveCapacityPoller {
    fn poll_writable(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

#[tokio::test]
async fn rebind_grows_receive_capacity_and_preserves_previous_socket_capacity() {
    let socket = ReceiveCapacitySocket::new(1);
    let config = EndpointConfig::default();
    let payload_size = config.get_max_udp_payload_size() as usize;
    let endpoint =
        Endpoint::new_with_abstract_socket(config, None, socket.clone(), Arc::new(TokioRuntime))
            .unwrap();
    assert_eq!(socket.capacity().await, payload_size);

    let gro = ReceiveCapacitySocket::new(64);
    endpoint.rebind_abstract(gro.clone()).unwrap();
    assert_eq!(gro.capacity().await, payload_size * 64);

    gro.capacity.store(0, Ordering::Relaxed);
    let smaller = ReceiveCapacitySocket::new(2);
    endpoint.rebind_abstract(smaller.clone()).unwrap();
    assert_eq!(smaller.capacity().await, payload_size * 64);
    // No connection traffic has arrived on the replacement socket, so GRO reads
    // from the previous socket must still have enough space.
    assert_eq!(gro.capacity().await, payload_size * 64);
    endpoint.close(0u32.into(), b"done");
}

#[tokio::test]
async fn rebind_recv() {
    let _guard = subscribe();

    let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let key = PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der());
    let cert = CertificateDer::from(cert.cert);

    let mut roots = rustls::RootCertStore::empty();
    roots.add(cert.clone()).unwrap();

    let mut client = Endpoint::client(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)).unwrap();
    let mut client_config = ClientConfig::with_root_certificates(Arc::new(roots)).unwrap();
    client_config.transport_config(Arc::new({
        let mut cfg = TransportConfig::default();
        cfg.max_concurrent_uni_streams(1u32.into());
        cfg
    }));
    client.set_default_client_config(client_config);

    let server_config =
        crate::ServerConfig::with_single_cert(vec![cert.clone()], key.into()).unwrap();
    let server = {
        let _guard = tracing::error_span!("server").entered();
        Endpoint::server(
            server_config,
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
        )
        .unwrap()
    };
    let server_addr = server.local_addr().unwrap();

    const MSG: &[u8; 5] = b"hello";

    let write_send = Arc::new(tokio::sync::Notify::new());
    let write_recv = write_send.clone();
    let connected_send = Arc::new(tokio::sync::Notify::new());
    let connected_recv = connected_send.clone();
    let server = tokio::spawn(async move {
        let connection = server.accept().await.unwrap().await.unwrap();
        info!("got conn");
        connected_send.notify_one();
        write_recv.notified().await;
        let mut stream = connection.open_uni().await.unwrap();
        stream.write_all(MSG).await.unwrap();
        stream.finish().unwrap();
        // Wait for the stream to be closed, one way or another.
        _ = stream.stopped().await;
    });

    let connection = {
        let _guard = tracing::error_span!("client").entered();
        client
            .connect(server_addr, "localhost")
            .unwrap()
            .await
            .unwrap()
    };
    info!("connected");
    connected_recv.notified().await;
    client
        .rebind(UdpSocket::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)).unwrap())
        .unwrap();
    info!("rebound");
    write_send.notify_one();
    let mut stream = connection.accept_uni().await.unwrap();
    assert_eq!(stream.read_to_end(MSG.len()).await.unwrap(), MSG);
    server.await.unwrap();
}

#[tokio::test]
async fn stream_id_flow_control() {
    let _guard = subscribe();
    let mut cfg = TransportConfig::default();
    cfg.max_concurrent_uni_streams(1u32.into());
    let endpoint = endpoint_with_config(cfg);

    let (client, server) = tokio::join!(
        endpoint
            .connect(endpoint.local_addr().unwrap(), "localhost")
            .unwrap(),
        async { endpoint.accept().await.unwrap().await }
    );
    let client = client.unwrap();
    let server = server.unwrap();

    // If `open_uni` doesn't get unblocked when the previous stream is dropped, this will time out.
    tokio::join!(
        async {
            client.open_uni().await.unwrap();
        },
        async {
            client.open_uni().await.unwrap();
        },
        async {
            client.open_uni().await.unwrap();
        },
        async {
            server.accept_uni().await.unwrap();
            server.accept_uni().await.unwrap();
        }
    );
}

#[tokio::test]
async fn two_datagram_readers() {
    let _guard = subscribe();
    let endpoint = endpoint();

    let (client, server) = tokio::join!(
        endpoint
            .connect(endpoint.local_addr().unwrap(), "localhost")
            .unwrap(),
        async { endpoint.accept().await.unwrap().await }
    );
    let client = client.unwrap();
    let server = server.unwrap();

    let done = tokio::sync::Notify::new();
    let (a, b, ()) = tokio::join!(
        async {
            let x = client.read_datagram().await.unwrap();
            done.notify_waiters();
            x
        },
        async {
            let x = client.read_datagram().await.unwrap();
            done.notify_waiters();
            x
        },
        async {
            server.send_datagram(b"one"[..].into()).unwrap();
            done.notified().await;
            server.send_datagram_wait(b"two"[..].into()).await.unwrap();
        }
    );
    assert!(*a == *b"one" || *b == *b"one");
    assert!(*a == *b"two" || *b == *b"two");
}

#[tokio::test]
async fn ping_reaches_peer() {
    let _guard = subscribe();
    let endpoint = endpoint();

    let (client, server) = tokio::join!(
        endpoint
            .connect(endpoint.local_addr().unwrap(), "localhost")
            .unwrap(),
        async { endpoint.accept().await.unwrap().await }
    );
    let client = client.unwrap();
    let server = server.unwrap();

    let before = server.stats().frame_rx.ping;
    client.ping();
    tokio::time::timeout(Duration::from_secs(5), async {
        while server.stats().frame_rx.ping == before {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("peer received no PING");
}

#[tokio::test]
async fn multiple_conns_with_zero_length_cids() {
    let _guard = subscribe();
    let mut factory = EndpointFactory::new();
    factory
        .endpoint_config
        .cid_generator(|| Box::new(RandomConnectionIdGenerator::new(0)));
    let server = {
        let _guard = error_span!("server").entered();
        factory.endpoint()
    };
    let server_addr = server.local_addr().unwrap();

    let client1 = {
        let _guard = error_span!("client1").entered();
        factory.endpoint()
    };
    let client2 = {
        let _guard = error_span!("client2").entered();
        factory.endpoint()
    };

    let client1 = async move {
        let conn = client1
            .connect(server_addr, "localhost")
            .unwrap()
            .await
            .unwrap();
        conn.closed().await;
    }
    .instrument(error_span!("client1"));
    let client2 = async move {
        let conn = client2
            .connect(server_addr, "localhost")
            .unwrap()
            .await
            .unwrap();
        conn.closed().await;
    }
    .instrument(error_span!("client2"));
    let server = async move {
        let client1 = server.accept().await.unwrap().await.unwrap();
        let client2 = server.accept().await.unwrap().await.unwrap();
        // Both connections are now concurrently live.
        client1.close(42u32.into(), &[]);
        client2.close(42u32.into(), &[]);
    }
    .instrument(error_span!("server"));
    tokio::join!(client1, client2, server);
}

#[tokio::test]
async fn stream_stopped() {
    let _guard = subscribe();
    let factory = EndpointFactory::new();
    let server = {
        let _guard = error_span!("server").entered();
        factory.endpoint()
    };
    let server_addr = server.local_addr().unwrap();

    let client = {
        let _guard = error_span!("client1").entered();
        factory.endpoint()
    };

    let client = async move {
        let conn = client
            .connect(server_addr, "localhost")
            .unwrap()
            .await
            .unwrap();
        let mut stream = conn.open_uni().await.unwrap();
        let stopped1 = stream.stopped();
        let stopped2 = stream.stopped();
        let stopped3 = stream.stopped();

        stream.write_all(b"hi").await.unwrap();
        // spawn one of the futures into a task
        let stopped1 = tokio::task::spawn(stopped1);
        // verify that both futures resolved
        let (stopped1, stopped2) = tokio::join!(stopped1, stopped2);
        assert!(matches!(stopped1, Ok(Ok(Some(val))) if val == 42u32.into()));
        assert!(matches!(stopped2, Ok(Some(val)) if val == 42u32.into()));
        // drop the stream
        drop(stream);
        // verify that a future also resolves after dropping the stream
        let stopped3 = stopped3.await;
        assert_eq!(stopped3, Ok(Some(42u32.into())));
    };
    let client = timeout(Duration::from_millis(100), client).instrument(error_span!("client"));
    let server = async move {
        let conn = server.accept().await.unwrap().await.unwrap();
        let mut stream = conn.accept_uni().await.unwrap();
        let mut buf = [0u8; 2];
        stream.read_exact(&mut buf).await.unwrap();
        stream.stop(42u32.into()).unwrap();
        conn
    }
    .instrument(error_span!("server"));
    let (client, conn) = tokio::join!(client, server);
    client.expect("timeout");
    drop(conn);
}

#[tokio::test]
async fn stream_stopped_2() {
    let _guard = subscribe();
    let endpoint = endpoint();

    let (conn, _server_conn) = tokio::try_join!(
        endpoint
            .connect(endpoint.local_addr().unwrap(), "localhost")
            .unwrap(),
        async { endpoint.accept().await.unwrap().await }
    )
    .unwrap();
    let send_stream = conn.open_uni().await.unwrap();
    let stopped = timeout(Duration::from_millis(100), send_stream.stopped())
        .instrument(error_span!("stopped"));
    tokio::pin!(stopped);
    // poll the future once so that the waker is registered.
    tokio::select! {
        biased;
        _x = &mut stopped => {},
        _x = std::future::ready(()) => {}
    }
    // drop the send stream
    drop(send_stream);
    // make sure the stopped future still resolves
    let res = stopped.await;
    assert_eq!(res, Ok(Ok(None)));
}

#[tokio::test]
async fn stream_drop_removes_blocked_reader() {
    let _guard = subscribe();

    for drop_stream in [false, true] {
        let endpoint_factory = EndpointFactory::new();
        let server = endpoint_factory.endpoint();
        let server_address = server.local_addr().unwrap();
        let client = endpoint_factory.endpoint();

        let server_task = tokio::spawn(async move {
            let conn = server.accept().await.unwrap().await.unwrap();
            let mut stream = conn.accept_uni().await.unwrap();

            // read "hello"
            let mut buf = [0u8; 5];
            stream.read_exact(&mut buf).await.unwrap();

            let (waker, wake_counter) = new_count_waker();
            let mut cx = Context::from_waker(&waker);
            // do a blocking read which will add the stream in conn.blocked_readers
            {
                let mut buf = [0u8; 64];
                let read_fut = stream.read(&mut buf);
                tokio::pin!(read_fut);
                assert!(matches!(read_fut.as_mut().poll(&mut cx), Poll::Pending));
            }

            if !drop_stream {
                assert_eq!(wake_counter.wakes(), 0);
                // We have a blocked reader, closing the connection should wake it. We use this as
                // a proxy to assert that the stream is in conn.blocked_readers.
                conn.close(0u32.into(), b"done");
                assert_eq!(wake_counter.wakes(), 1);
            } else {
                // dropping the stream should remove it from conn.blocked_readers, so we don't
                // expect any wakeups
                drop(stream);
                assert_eq!(wake_counter.wakes(), 0, "no wakeups should have occurred");
                conn.close(0u32.into(), b"done");
                assert_eq!(wake_counter.wakes(), 0, "no wakeups should have occurred");
            }
        });

        let conn = client
            .connect(server_address, "localhost")
            .unwrap()
            .await
            .unwrap();
        let mut stream = conn.open_uni().await.unwrap();
        // need to send some data to actually start the stream
        stream.write_all(b"hello").await.unwrap();

        server_task.await.unwrap();
    }
}

/// Test that dropping a `RecvStream` after cancelling a read and then
/// explicitly `stop`ing it doesn't panic.
#[tokio::test]
async fn recv_stream_cancel_stop_drop() {
    let _guard = subscribe();
    let factory = EndpointFactory::new();
    let server = {
        let _guard = error_span!("server").entered();
        factory.endpoint()
    };
    let server_addr = server.local_addr().unwrap();

    let client = {
        let _guard = error_span!("client").entered();
        factory.endpoint()
    };
    let recv_dropped = tokio::sync::SetOnce::new();
    join!(
        async {
            let conn = server.accept().await.unwrap().await.unwrap();
            let mut recv = conn.accept_uni().await.unwrap();
            // Create a future to read from the stream, poll it once, then immediately drop it
            {
                let fut = pin!(recv.read_to_end(usize::MAX));
                let mut cx = Context::from_waker(Waker::noop());
                assert!(fut.poll(&mut cx).is_pending());
            }
            recv_dropped.set(()).unwrap();
            recv.stop(0u32.into()).unwrap();
        },
        async {
            let conn = client
                .connect(server_addr, "localhost")
                .unwrap()
                .await
                .unwrap();
            let mut send = conn.open_uni().await.unwrap();
            _ = send.write_all(b"hello").await;
            // Don't drop (finish) the send stream until the read has been
            // cancelled by the server, ensuring that read_to_end can't complete
            // immediately.
            recv_dropped.wait().await;
        },
    );
}

#[derive(Default)]
struct WakeCounter {
    wakes: AtomicUsize,
}

impl WakeCounter {
    fn wakes(&self) -> usize {
        self.wakes.load(Ordering::SeqCst)
    }
}

fn new_count_waker() -> (Waker, Arc<WakeCounter>) {
    // instance of WakeCounter
    let counter = Arc::new(WakeCounter::default());

    // convert
    let waker = unsafe { Waker::from_raw(raw_waker(counter.clone())) };
    (waker, counter)
}

fn raw_waker(counter: Arc<WakeCounter>) -> RawWaker {
    // Store an Arc<WakeCounter> behind the raw pointer.
    let ptr = Arc::into_raw(counter) as *const ();
    RawWaker::new(ptr, &VTABLE)
}

static VTABLE: RawWakerVTable =
    RawWakerVTable::new(clone_waker, wake_waker, wake_by_ref_waker, drop_waker);

unsafe fn clone_waker(data: *const ()) -> RawWaker {
    unsafe {
        let arc = Arc::<WakeCounter>::from_raw(data as *const WakeCounter);
        let cloned = arc.clone();
        std::mem::forget(arc);
        raw_waker(cloned)
    }
}

unsafe fn wake_waker(data: *const ()) {
    unsafe {
        let arc = Arc::<WakeCounter>::from_raw(data as *const WakeCounter);
        arc.wakes.fetch_add(1, Ordering::SeqCst);
        // arc drops here
    }
}

unsafe fn wake_by_ref_waker(data: *const ()) {
    unsafe {
        let arc = Arc::<WakeCounter>::from_raw(data as *const WakeCounter);
        arc.wakes.fetch_add(1, Ordering::SeqCst);
        std::mem::forget(arc);
    }
}

unsafe fn drop_waker(data: *const ()) {
    unsafe {
        drop(Arc::<WakeCounter>::from_raw(data as *const WakeCounter));
    }
}

#[cfg(target_os = "linux")]
#[derive(Debug)]
struct PreparedSocket(std::sync::Mutex<Option<crate::PreparedBatch>>);

#[cfg(target_os = "linux")]
impl AsyncUdpSocket for PreparedSocket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        Box::pin(ReceiveCapacityPoller)
    }
    fn try_send(&self, _: &udp::Transmit<'_>) -> io::Result<()> {
        Ok(())
    }
    fn poll_recv(
        &self,
        _: &mut Context<'_>,
        _: &mut [IoSliceMut<'_>],
        _: &mut [udp::RecvMeta],
    ) -> Poll<io::Result<usize>> {
        panic!("direct read raced a prepared reader")
    }
    fn poll_prepared(&self, _: &mut Context<'_>) -> Option<Poll<io::Result<crate::PreparedBatch>>> {
        Some(match self.0.lock().unwrap().take() {
            Some(data) => Poll::Ready(Ok(data)),
            None => Poll::Pending,
        })
    }
    fn local_addr(&self) -> io::Result<SocketAddr> {
        Ok(([127, 0, 0, 1], 4433).into())
    }
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn prepared_batch_rejects_mismatched_metadata_and_excess_messages() {
    for (count, len, stride) in [(1, 2, 1), (1, 1, 0), (udp::BATCH_SIZE + 1, 1, 1), (0, 0, 0)] {
        let meta = udp::RecvMeta {
            len,
            stride,
            ..Default::default()
        };
        let socket = Arc::new(PreparedSocket(std::sync::Mutex::new(Some(vec![
            (
                meta,
                bytes::BytesMut::from(&[0u8][..])
            );
            count
        ]))));
        let ep = Endpoint::new_with_abstract_socket(
            EndpointConfig::default(),
            None,
            socket,
            Arc::new(TokioRuntime),
        )
        .unwrap();
        assert!(timeout(Duration::from_secs(1), ep.accept())
            .await
            .unwrap()
            .is_none());
    }
}

#[cfg(target_os = "linux")]
fn fail_receive(endpoint: &Endpoint) {
    // An invalid prepared batch takes the same terminal path as a lost reader.
    let meta = udp::RecvMeta {
        len: 1,
        stride: 0,
        ..Default::default()
    };
    endpoint
        .rebind_abstract(Arc::new(PreparedSocket(std::sync::Mutex::new(Some(vec![
            (meta, bytes::BytesMut::from(&[0u8][..])),
        ])))))
        .unwrap();
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn lost_driver_wakes_existing_idle_waiters() {
    let endpoints = EndpointFactory::new();
    let server = endpoints.endpoint();
    let client = endpoints.endpoint();
    let (_local, _remote) = join!(
        client
            .connect(server.local_addr().unwrap(), "localhost")
            .unwrap(),
        async { server.accept().await.unwrap().await }
    );
    let (_local, _remote) = (_local.unwrap(), _remote.unwrap());
    let mut idle = pin!(server.wait_idle());
    std::future::poll_fn(|cx| {
        assert!(idle.as_mut().poll(cx).is_pending());
        Poll::Ready(())
    })
    .await;
    fail_receive(&server);
    assert!(timeout(Duration::from_secs(1), server.accept())
        .await
        .unwrap()
        .is_none());
    timeout(Duration::from_secs(1), idle)
        .await
        .expect("wait_idle missed terminal driver failure");
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn lost_driver_rejects_an_already_dequeued_initial() {
    let endpoints = EndpointFactory::new();
    let server = endpoints.endpoint();
    let client = endpoints.endpoint();
    let _local = client
        .connect(server.local_addr().unwrap(), "localhost")
        .unwrap();
    let incoming = timeout(Duration::from_secs(1), server.accept())
        .await
        .unwrap()
        .unwrap();
    fail_receive(&server);
    assert!(timeout(Duration::from_secs(1), server.accept())
        .await
        .unwrap()
        .is_none());
    assert!(matches!(
        incoming.accept(),
        Err(crate::ConnectionError::LocallyClosed)
    ));
    assert_eq!(server.stats().accepted_handshakes, 0);
}

#[derive(Debug)]
struct FailedWriter;

impl AsyncUdpSocket for FailedWriter {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        Box::pin(ReceiveCapacityPoller)
    }
    fn try_send(&self, _: &udp::Transmit<'_>) -> io::Result<()> {
        Err(io::ErrorKind::BrokenPipe.into())
    }
    fn poll_recv(
        &self,
        _: &mut Context<'_>,
        _: &mut [IoSliceMut<'_>],
        _: &mut [udp::RecvMeta],
    ) -> Poll<io::Result<usize>> {
        Poll::Pending
    }
    fn local_addr(&self) -> io::Result<SocketAddr> {
        Ok(([127, 0, 0, 1], 4433).into())
    }
}

#[tokio::test]
async fn terminal_send_failure_wakes_connecting() {
    let ep = endpoint();
    ep.rebind_abstract(Arc::new(FailedWriter)).unwrap();
    let pending = ep
        .connect(([127, 0, 0, 1], 4434).into(), "localhost")
        .unwrap();
    let result = timeout(Duration::from_secs(1), pending)
        .await
        .expect("failed writer left Connecting pending");
    assert!(matches!(
        result,
        Err(crate::ConnectionError::TransportError(_))
    ));
    timeout(Duration::from_secs(1), ep.wait_idle())
        .await
        .unwrap();
}

#[tokio::test]
async fn terminal_send_failure_releases_an_established_peer_without_dropping_the_handle() {
    let endpoints = EndpointFactory::new();
    let server = endpoints.endpoint();
    let client = endpoints.endpoint();
    let (a, b) = join!(
        client
            .connect(server.local_addr().unwrap(), "localhost")
            .unwrap(),
        async { server.accept().await.unwrap().await }
    );
    let (a, _b) = (a.unwrap(), b.unwrap());
    let mut stream = a.open_uni().await.unwrap();
    client.rebind_abstract(Arc::new(FailedWriter)).unwrap();
    let _ = stream.write_all(b"message").await;
    timeout(Duration::from_secs(1), a.closed())
        .await
        .expect("failed writer did not close the connection");
    timeout(Duration::from_secs(1), client.wait_idle())
        .await
        .expect("stale handle retained endpoint admission");
    assert_eq!(client.open_connections(), 0);
    // Reuse the freed connection index before releasing the stale handle.
    client
        .rebind(UdpSocket::bind("127.0.0.1:0").unwrap())
        .unwrap();
    let (fresh, other) = join!(
        client
            .connect(server.local_addr().unwrap(), "localhost")
            .unwrap(),
        async { server.accept().await.unwrap().await }
    );
    let (fresh, other) = (fresh.unwrap(), other.unwrap());
    drop((stream, a));
    let mut tx = fresh.open_uni().await.unwrap();
    tx.write_all(b"fresh").await.unwrap();
    tx.finish().unwrap();
    let mut rx = timeout(Duration::from_secs(1), other.accept_uni())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(rx.read_to_end(5).await.unwrap(), b"fresh");
    assert_eq!(client.open_connections(), 1);
}

#[derive(Debug)]
struct BlockOnce {
    inner: Arc<dyn AsyncUdpSocket>,
    attempts: AtomicUsize,
}

impl AsyncUdpSocket for BlockOnce {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        self.inner.clone().create_io_poller()
    }
    fn try_send(&self, t: &udp::Transmit<'_>) -> io::Result<()> {
        if self.attempts.fetch_add(1, Ordering::Relaxed) == 0 {
            return Err(io::ErrorKind::WouldBlock.into());
        }
        self.inner.try_send(t)
    }
    fn poll_recv(
        &self,
        cx: &mut Context<'_>,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [udp::RecvMeta],
    ) -> Poll<io::Result<usize>> {
        self.inner.poll_recv(cx, bufs, meta)
    }
    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.inner.local_addr()
    }
}

#[tokio::test]
async fn send_would_block_preserves_the_pending_initial() {
    let endpoints = EndpointFactory::new();
    let server = endpoints.endpoint();
    let client = endpoints.endpoint();
    let socket = Arc::new(BlockOnce {
        inner: crate::Runtime::wrap_udp_socket(
            &TokioRuntime,
            UdpSocket::bind("127.0.0.1:0").unwrap(),
        )
        .unwrap(),
        attempts: AtomicUsize::new(0),
    });
    client.rebind_abstract(socket.clone()).unwrap();
    let (a, b) = timeout(Duration::from_secs(2), async {
        join!(
            client
                .connect(server.local_addr().unwrap(), "localhost")
                .unwrap(),
            async { server.accept().await.unwrap().await }
        )
    })
    .await
    .unwrap();
    assert!(a.is_ok() && b.is_ok());
    assert!(socket.attempts.load(Ordering::Relaxed) > 1);
    assert_eq!(server.stats().accepted_handshakes, 1);
}

#[tokio::test]
async fn receive_batch_time_excludes_time_before_the_read() {
    receive_initial_after_batch(false, 1).await;
}

#[tokio::test]
async fn rebind_preserves_previous_socket_receive_budget_wakeup() {
    receive_initial_after_batch(true, 1).await;
}

#[tokio::test]
async fn quiet_replacement_drains_multiple_previous_socket_initials() {
    receive_initial_after_batch(true, 4).await;
}

async fn receive_initial_after_batch(rebind: bool, count: usize) {
    // The second batch contains a fresh Initial. In the rebind case the
    // first batch consumes the whole receive budget on the previous socket.
    // The replacement stays quiet and cannot wake the driver for us.
    #[derive(Debug)]
    struct Batch {
        epoch: Instant,
        rebind: bool,
        reads: AtomicUsize,
        slow_last_read: bool,
        data: std::sync::Mutex<Vec<Vec<u8>>>,
    }
    impl crate::Runtime for Batch {
        fn now(&self) -> Instant {
            // A 1 s jump tests the single read timestamp. Do not age
            // other queued Initials past the 100 ms timeout in the multi-peer case.
            if !self.slow_last_read || !self.data.lock().unwrap().is_empty() {
                if self.rebind && self.reads.load(Ordering::Relaxed) != 0 {
                    self.epoch + Duration::from_millis(self.reads.load(Ordering::Relaxed) as u64)
                } else {
                    self.epoch
                }
            } else {
                self.epoch + Duration::from_secs(1)
            }
        }
        fn spawn(&self, future: Pin<Box<dyn Future<Output = ()> + Send>>) {
            tokio::spawn(future);
        }
        fn new_timer(&self, t: Instant) -> Pin<Box<dyn crate::AsyncTimer>> {
            crate::Runtime::new_timer(&TokioRuntime, t)
        }
        fn wrap_udp_socket(&self, _: UdpSocket) -> io::Result<Arc<dyn AsyncUdpSocket>> {
            unreachable!()
        }
    }
    impl AsyncUdpSocket for Batch {
        fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
            Box::pin(ReceiveCapacityPoller)
        }
        fn try_send(&self, _: &udp::Transmit<'_>) -> io::Result<()> {
            Ok(())
        }
        fn poll_recv(
            &self,
            _: &mut Context<'_>,
            bufs: &mut [IoSliceMut<'_>],
            metas: &mut [udp::RecvMeta],
        ) -> Poll<io::Result<usize>> {
            if self.reads.fetch_add(1, Ordering::Relaxed) == 0 {
                // A zero-length UDP datagram is a successful socket read.
                metas[0] = udp::RecvMeta::default();
                return Poll::Ready(Ok(1));
            }
            let Some(data) = self.data.lock().unwrap().pop() else {
                return Poll::Pending;
            };
            bufs[0][..data.len()].copy_from_slice(&data);
            metas[0] = udp::RecvMeta {
                addr: ([127, 0, 0, 1], 4434).into(),
                len: data.len(),
                stride: data.len(),
                ..Default::default()
            };
            Poll::Ready(Ok(1))
        }
        fn local_addr(&self) -> io::Result<SocketAddr> {
            Ok(([127, 0, 0, 1], 4433).into())
        }
    }

    let factory = EndpointFactory::new();
    let mut roots = RootCertStore::empty();
    roots.add(factory.cert.cert.der().clone()).unwrap();
    let client = ClientConfig::with_root_certificates(Arc::new(roots)).unwrap();
    let mut peer = proto::Endpoint::new(Default::default(), None, true, None);
    let epoch = Instant::now();
    // Distinct connection IDs on the same address. Keep every accepted
    // connection alive while the endpoint drains the remaining batches.
    let mut packets = Vec::new();
    for _ in 0..count {
        let (_, mut conn) = peer
            .connect(
                epoch,
                client.clone(),
                ([127, 0, 0, 1], 4433).into(),
                "localhost",
            )
            .unwrap();
        let mut data = Vec::new();
        let packet = conn.poll_transmit(epoch, 1, &mut data).unwrap();
        assert_eq!(packet.size, data.len());
        packets.push(data);
    }
    let socket = Arc::new(Batch {
        epoch,
        rebind,
        reads: AtomicUsize::new(0),
        slow_last_read: count == 1,
        data: std::sync::Mutex::new(packets),
    });
    let key = PrivateKeyDer::Pkcs8(factory.cert.signing_key.serialize_der().into());
    let mut server =
        crate::ServerConfig::with_single_cert(vec![factory.cert.cert.der().clone()], key).unwrap();
    let mut transport = TransportConfig::default();
    transport.max_idle_timeout(Some(Duration::from_millis(100).try_into().unwrap()));
    server.transport_config(Arc::new(transport));
    let endpoint = Endpoint::new_with_abstract_socket(
        Default::default(),
        Some(server),
        socket.clone(),
        socket,
    )
    .unwrap();
    if rebind {
        // No await before the rebind on this current-thread runtime.
        endpoint
            .rebind_abstract(ReceiveCapacitySocket::new(1))
            .unwrap();
    }
    let mut connections = Vec::new();
    for _ in 0..count {
        let initial = timeout(Duration::from_secs(2), endpoint.accept())
            .await
            .unwrap()
            .unwrap();
        let connecting = initial
            .accept()
            .expect("a newly received batch must be fresh");
        connections.push(connecting);
    }
}

#[tokio::test]
async fn idle_check_coalesces_waiters_and_never_opens_a_stream() {
    timeout(Duration::from_secs(5), async {
        let endpoints = EndpointFactory::new();
        let server = endpoints.endpoint();
        let mut transport = TransportConfig::default();
        transport.mtu_discovery_config(None);
        let client = endpoints.endpoint_with_config(transport);
        let (a, b) = join!(
            client
                .connect(server.local_addr().unwrap(), "localhost")
                .unwrap(),
            async { server.accept().await.unwrap().await }
        );
        let (a, b) = (a.unwrap(), b.unwrap());
        sleep(a.rtt() * 2 + Duration::from_millis(100)).await;
        let before = a.stats().frame_tx.ping;
        // Arm every waiter on this same task before letting the driver run.
        let mut waiting: Vec<_> = (0..16)
            .map(|_| Box::pin(a.check_after_idle(Duration::ZERO, true)))
            .collect();
        std::future::poll_fn(|cx| {
            for w in &mut waiting {
                assert!(w.as_mut().poll(cx).is_pending());
            }
            Poll::Ready(())
        })
        .await;
        drop(waiting.pop());
        for w in waiting {
            w.await.unwrap();
        }
        a.check_after_idle(Duration::from_secs(3), false)
            .await
            .unwrap();
        assert_eq!(a.stats().frame_tx.ping, before + 1);
        assert_eq!(a.stats().frame_tx.stream, 0);
        let (mut w, _r) = a.open_bi().await.unwrap();
        assert_eq!(w.id().index(), 0);
        w.write_all(b"ok").await.unwrap();
        let (_tx, mut rx) = b.accept_bi().await.unwrap();
        let mut data = [0; 2];
        rx.read_exact(&mut data).await.unwrap();
        assert_eq!(&data, b"ok");
        sleep(a.rtt() * 2 + Duration::from_millis(100)).await;
        let mut pending = Box::pin(a.check_after_idle(Duration::ZERO, true));
        std::future::poll_fn(|cx| {
            assert!(pending.as_mut().poll(cx).is_pending());
            Poll::Ready(())
        })
        .await;
        a.close(0u32.into(), b"");
        assert!(pending.await.is_err());
    })
    .await
    .unwrap()
}

#[cfg(all(target_os = "linux", feature = "runtime-tokio"))]
mod pooled_client {
    use super::*;

    fn client(factory: &EndpointFactory) -> Endpoint {
        let mut roots = RootCertStore::empty();
        roots.add(factory.cert.cert.der().clone()).unwrap();
        let mut ep = Endpoint::new_pooled_client(
            factory.endpoint_config.clone(),
            UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap(),
            &crate::ReceiveBuffers::default(),
        )
        .unwrap();
        ep.set_default_client_config(
            ClientConfig::with_root_certificates(Arc::new(roots)).unwrap(),
        );
        ep
    }

    async fn pair(client: &Endpoint, server: &Endpoint) -> (crate::Connection, crate::Connection) {
        let (left, right) = join!(
            client
                .connect(server.local_addr().unwrap(), "localhost")
                .unwrap(),
            async { server.accept().await.unwrap().await }
        );
        (left.unwrap(), right.unwrap())
    }

    async fn check(sender: &crate::Connection, reader: &crate::Connection, byte: u8) {
        let payload = vec![byte; 256 * 1024 + 17];
        join!(
            async {
                let mut tx = sender.open_uni().await.unwrap();
                tx.write_all(&payload).await.unwrap();
                tx.finish().unwrap();
                assert!(tx.stopped().await.unwrap().is_none());
            },
            async {
                let mut rx = reader.accept_uni().await.unwrap();
                assert_eq!(rx.read_to_end(payload.len()).await.unwrap(), payload);
            }
        );
    }

    #[tokio::test]
    async fn unused_pooled_client_does_not_hold_socket() {
        let ep = client(&EndpointFactory::new());
        let addr = ep.local_addr().unwrap();
        drop(ep);
        reclaim_client_port(addr).await;
    }

    async fn reclaim_client_port(addr: SocketAddr) {
        timeout(Duration::from_secs(2), async {
            loop {
                match UdpSocket::bind(addr) {
                    Ok(_) => return,
                    Err(e) if e.kind() == io::ErrorKind::AddrInUse => {
                        tokio::task::yield_now().await
                    }
                    Err(e) => panic!("rebinding failed: {e}"),
                }
            }
        })
        .await
        .expect("client socket still held");
    }

    #[tokio::test]
    async fn terminal_input_before_first_connection_stops_connecting() {
        let factory = EndpointFactory::new();
        let client = client(&factory);
        let remote = factory.endpoint();
        fail_receive(&client);
        assert!(
            timeout(Duration::from_secs(2), client.accept())
                .await
                .unwrap()
                .is_none()
        );
        assert!(
            client
                .connect(remote.local_addr().unwrap(), "localhost")
                .is_err()
        );
    }

    #[tokio::test]
    async fn both_connections_terminate_after_receive_failure() {
        let factory = EndpointFactory::new();
        let client = client(&factory);
        let server = factory.endpoint();
        timeout(Duration::from_secs(6), async {
            let (a, _b) = pair(&client, &server).await;
            let (c, _d) = pair(&client, &server).await;
            fail_receive(&client);
            let _ = join!(a.closed(), c.closed(), client.wait_idle());
            assert!(a.close_reason().is_some() && c.close_reason().is_some());
        })
        .await
        .expect("dropped endpoint failed to wake both drivers");
    }

    #[tokio::test]
    async fn second_connection_transfers_after_rebind_and_first_close() {
        let factory = EndpointFactory::new();
        let client = client(&factory);
        let server = factory.endpoint();
        timeout(Duration::from_secs(8), async {
            let (a, b) = pair(&client, &server).await;
            let (c, d) = pair(&client, &server).await;
            join!(check(&a, &b, 11), check(&d, &c, 19));
            client
                .rebind(UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap())
                .unwrap();
            join!(check(&b, &a, 29), check(&c, &d, 37));
            a.close(0u32.into(), b"first");
            b.closed().await;
            check(&c, &d, 43).await;
            c.close(0u32.into(), b"second");
            d.closed().await;
            client.wait_idle().await;
        })
        .await
        .expect("connection stalled after rebind");
    }

    // No yield between constructing the first connection and cancelling
    // it. A dedicated driver may still be waiting for its first poll.
    #[tokio::test]
    async fn cancelling_first_connect_and_idle_wait_keeps_second_live() {
        let factory = EndpointFactory::new();
        let client = client(&factory);
        let sink = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let server = factory.endpoint();
        timeout(Duration::from_secs(8), async {
            let first = client
                .connect(sink.local_addr().unwrap(), "localhost")
                .unwrap();
            assert_eq!(client.open_connections(), 1);
            {
                let mut idle = std::pin::pin!(client.wait_idle());
                std::future::poll_fn(|cx| {
                    assert!(std::future::Future::poll(idle.as_mut(), cx).is_pending());
                    std::task::Poll::Ready(())
                })
                .await;
            }
            drop(first);
            let (second, peer) = pair(&client, &server).await;
            check(&second, &peer, 41).await;
            second.close(0u32.into(), b"complete");
            let _ = join!(client.wait_idle(), client.wait_idle());
            assert_eq!(client.open_connections(), 0);
        })
        .await
        .expect("cancelled connection or idle waiter prevented cleanup");
    }

    #[tokio::test]
    async fn failed_first_writer_can_be_replaced_before_old_handles_drop() {
        let factory = EndpointFactory::new();
        let client = client(&factory);
        let server = factory.endpoint();
        timeout(Duration::from_secs(8), async {
            let (old, _peer) = pair(&client, &server).await;
            let mut stream = old.open_uni().await.unwrap();
            client.rebind_abstract(Arc::new(FailedWriter)).unwrap();
            let _ = stream.write_all(b"payload").await;
            old.closed().await;
            client.wait_idle().await;
            assert_eq!(client.open_connections(), 0);

            client
                .rebind(UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap())
                .unwrap();
            let (fresh, reader) = pair(&client, &server).await;
            drop((stream, old));
            check(&fresh, &reader, 42).await;
            assert_eq!(client.open_connections(), 1);
            fresh.close(0u32.into(), b"done");
            client.wait_idle().await;
        })
        .await
        .expect("replacement stalled after terminal write error");
    }

    #[tokio::test]
    async fn closed_before_connect_releases_both_bound_sockets() {
        let factory = EndpointFactory::new();
        let client = client(&factory);
        let old = client.local_addr().unwrap();
        client
            .rebind(UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap())
            .unwrap();
        let new = client.local_addr().unwrap();
        client.close(0u32.into(), b"cancelled");
        assert!(matches!(
            client.connect(old, "localhost"),
            Err(crate::ConnectError::EndpointStopping)
        ));
        drop(client);
        join!(reclaim_client_port(old), reclaim_client_port(new));
    }

    #[tokio::test]
    async fn closing_second_first_releases_socket_before_runtime_shutdown() {
        let factory = EndpointFactory::new();
        let server = factory.endpoint();
        let client = client(&factory);
        let addr = client.local_addr().unwrap();
        timeout(Duration::from_secs(8), async {
            let (first, peer) = pair(&client, &server).await;
            let (second, other) = pair(&client, &server).await;
            second.close(0u32.into(), b"second");
            other.closed().await;
            check(&first, &peer, 43).await;
            first.close(0u32.into(), b"first");
            client.wait_idle().await;
            assert_eq!(client.open_connections(), 0);
        })
        .await
        .expect("first connection stalled after the second closed");
        drop(client);
        // Keep Tokio running: cancellation of the runtime must not be
        // what releases the last handle to the UDP socket.
        reclaim_client_port(addr).await;
    }
}
