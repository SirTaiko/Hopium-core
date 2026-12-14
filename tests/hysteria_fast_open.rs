#![cfg(feature = "hysteria2-inbound")]

use mvpn_core::{Config, Engine};
use mvpn_hysteria2::{Client, ClientConfig, Request, Server, ServerConfig, TcpRequest};
use serde_json::json;
use std::{io, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
    time::timeout,
};

struct Fixture {
    server: Server,
    cert: String,
    password: String,
}

impl Fixture {
    fn new() -> Self {
        Self::with_server(|config| Server::bind("127.0.0.1:0".parse().unwrap(), config).unwrap())
    }

    fn with_server(bind: impl FnOnce(ServerConfig) -> Server) -> Self {
        let key = rcgen::KeyPair::generate().unwrap();
        let mut params = rcgen::CertificateParams::new(vec!["localhost".into()]).unwrap();
        let now = rcgen::date_time_ymd(1970, 1, 1) + std::time::UNIX_EPOCH.elapsed().unwrap();
        params.not_before = now - Duration::from_secs(60);
        params.not_after = now + Duration::from_secs(600);
        let cert = params.self_signed(&key).unwrap().pem();
        let password = getrandom::u64().unwrap().to_string();
        let config =
            ServerConfig::new(&cert, &key.serialize_pem(), vec![password.clone()]).unwrap();
        let server = bind(config);
        Self {
            server,
            cert,
            password,
        }
    }

    async fn request(&self) -> TcpRequest {
        let Request::Tcp(request) = self.server.accept().await.unwrap() else {
            panic!("expected TCP");
        };
        assert_eq!(request.destination(), "127.0.0.1:8080");
        request
    }

    fn client_config(&self) -> ClientConfig {
        ClientConfig::new(
            "127.0.0.1".into(),
            self.server.local_addr().unwrap().port(),
            "localhost".into(),
            self.password.clone(),
            Some(self.cert.clone()),
        )
        .unwrap()
    }

    async fn client(&self) -> Client {
        self.client_config().connect().await.unwrap()
    }

    async fn proxy(&self, protocol: &str, fast: bool) -> Engine {
        let mut config = json!({
            "inbounds":[{"type":protocol,"listen":"127.0.0.1","listen_port":0}],
            "outbounds":[{"type":"hysteria2","tag":"hy","server":"127.0.0.1",
                "server_port":self.server.local_addr().unwrap().port(),"password":self.password,
                "tls":{"enabled":true,"server_name":"localhost","certificate":self.cert}}]
        });
        if fast {
            config["outbounds"][0]["fast_open"] = json!(true);
        }
        Engine::start(Config::parse(&config.to_string()).unwrap())
            .await
            .unwrap()
    }
}

#[tokio::test]
async fn socks_waits_for_confirmation_unless_explicitly_enabled() {
    timeout(Duration::from_secs(10), async {
        let fixture = Fixture::new();
        for fast in [false, true] {
            let engine = fixture.proxy("socks", fast).await;
            let mut socket = TcpStream::connect(engine.listeners()[0].1).await.unwrap();
            socket.write_all(&[5, 1, 0]).await.unwrap();
            let mut method = [0; 2];
            socket.read_exact(&mut method).await.unwrap();
            assert_eq!(method, [5, 0]);
            socket
                .write_all(&[5, 1, 0, 1, 127, 0, 0, 1, 31, 144])
                .await
                .unwrap();
            let request = fixture.request().await;
            let mut status = [0; 10];
            if fast {
                socket.read_exact(&mut status).await.unwrap();
                assert_eq!(&status[..2], &[5, 0]);
                socket.write_all(b"early").await.unwrap();
                socket.shutdown().await.unwrap();
                let mut peer = request.accept().await.unwrap();
                let mut data = Vec::new();
                peer.read_to_end(&mut data).await.unwrap();
                assert_eq!(data, b"early");
                peer.write_all(b"answer").await.unwrap();
                peer.shutdown().await.unwrap();
                data.clear();
                socket.read_to_end(&mut data).await.unwrap();
                assert_eq!(data, b"answer");
                assert_eq!(engine.transferred_bytes(), (5, 6));
            } else {
                assert!(
                    timeout(Duration::from_millis(50), socket.peek(&mut status))
                        .await
                        .is_err()
                );
                request.reject().await.unwrap();
                socket.read_exact(&mut status).await.unwrap();
                assert_ne!(status[1], 0);
                assert_eq!(engine.transferred_bytes(), (0, 0));
            }
            engine.shutdown().await;
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn http_connect_reports_a_refusal_or_closes_an_early_tunnel() {
    timeout(Duration::from_secs(10), async {
        let fixture = Fixture::new();
        for fast in [false, true] {
            let engine = fixture.proxy("http", fast).await;
            let mut socket = TcpStream::connect(engine.listeners()[0].1).await.unwrap();
            socket
                .write_all(b"CONNECT 127.0.0.1:8080 HTTP/1.1\r\nHost: 127.0.0.1:8080\r\n\r\n")
                .await
                .unwrap();
            let request = fixture.request().await;
            if !fast {
                assert!(
                    timeout(Duration::from_millis(50), socket.peek(&mut [0; 1]))
                        .await
                        .is_err()
                );
            }
            let mut header = Vec::new();
            let response = async {
                while !header.ends_with(b"\r\n\r\n") {
                    assert!(header.len() < 8192);
                    header.push(socket.read_u8().await.unwrap());
                }
            };
            if fast {
                response.await;
                assert!(header.starts_with(b"HTTP/1.1 200 "));
                request.reject().await.unwrap();
                // A late refusal must never be delivered as application bytes.
                match socket.read_u8().await.unwrap_err().kind() {
                    io::ErrorKind::UnexpectedEof | io::ErrorKind::ConnectionReset => {}
                    other => panic!("unexpected tunnel error: {other:?}"),
                }
            } else {
                request.reject().await.unwrap();
                response.await;
                assert!(header.starts_with(b"HTTP/1.1 502 "));
            }
            assert_eq!(engine.transferred_bytes(), (0, 0));
            engine.shutdown().await;
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn rejection_after_cancelled_read_is_reported_once_and_never_replayed() {
    timeout(Duration::from_secs(10), async {
        let fixture = Fixture::new();
        let client = fixture.client().await;
        let mut stream = client.open_tcp_fast("127.0.0.1:8080").await.unwrap();
        let request = fixture.request().await;
        stream.write_all(b"once").await.unwrap();
        assert!(
            timeout(Duration::from_millis(50), stream.read_u8())
                .await
                .is_err()
        );
        request.reject().await.unwrap();
        assert_eq!(
            stream.read_u8().await.unwrap_err().kind(),
            io::ErrorKind::ConnectionRefused
        );
        assert_eq!(
            stream.read_u8().await.unwrap_err().kind(),
            io::ErrorKind::ConnectionAborted
        );
        assert!(stream.write_all(b"more").await.is_err());
        let mut block = bytes::Bytes::from_static(b"pending");
        let error = std::future::poll_fn(|cx| stream.poll_write_chunk(cx, &mut block))
            .await
            .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::ConnectionAborted);
        assert_eq!(&block[..], b"pending");
        assert!(
            timeout(Duration::from_millis(50), fixture.server.accept())
                .await
                .is_err()
        );
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn owned_write_keeps_the_unsent_tail_until_the_peer_reads() {
    // Exceed the initial per-stream receive window. Do not start the peer
    // reader until a partial write and a cancelled poll have both occurred.
    const SIZE: usize = 9 * 1024 * 1024 + 19;
    timeout(Duration::from_secs(30), async {
        let fixture = Fixture::new();
        let client = fixture.client().await;
        let mut stream = client.open_tcp_fast("127.0.0.1:8080").await.unwrap();
        let request = fixture.request().await;
        let mut block = bytes::Bytes::from((0..SIZE).map(|i| (i % 251) as u8).collect::<Vec<_>>());
        let start = block.as_ptr();
        let accepted = std::future::poll_fn(|cx| stream.poll_write_chunk(cx, &mut block))
            .await
            .unwrap();
        assert!((1..SIZE).contains(&accepted));
        assert_eq!(block.len(), SIZE - accepted);
        assert_eq!(block.as_ptr(), start.wrapping_add(accepted));
        let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
        assert!(stream.poll_write_chunk(&mut cx, &mut block).is_pending());
        assert_eq!(block.len(), SIZE - accepted);
        assert_eq!(block.as_ptr(), start.wrapping_add(accepted));
        let send = async {
            while !block.is_empty() {
                let before = block.len();
                let n = std::future::poll_fn(|cx| stream.poll_write_chunk(cx, &mut block))
                    .await
                    .unwrap();
                assert!(n > 0);
                assert_eq!(block.len() + n, before);
            }
            stream.shutdown().await.unwrap();
            assert_eq!(stream.read_u8().await.unwrap(), 42);
        };
        let receive = async {
            let mut peer = request.accept().await.unwrap();
            let mut packet = vec![0; 32 * 1024];
            let mut seen = 0;
            loop {
                let n = peer.read(&mut packet).await.unwrap();
                if n == 0 {
                    break;
                }
                assert!(
                    packet[..n]
                        .iter()
                        .enumerate()
                        .all(|(i, b)| *b == ((seen + i) % 251) as u8)
                );
                seen += n;
            }
            assert_eq!(seen, SIZE);
            peer.write_u8(42).await.unwrap();
            peer.shutdown().await.unwrap();
        };
        tokio::join!(send, receive);
    })
    .await
    .unwrap();
}

#[test]
fn fast_open_is_a_boolean_hysteria_outbound_option_only() {
    let mut cfg = json!({"outbounds":[{"type":"direct"}]});
    assert!(Config::parse(&cfg.to_string()).is_ok());
    cfg["outbounds"][0]["fast_open"] = json!(true);
    assert!(Config::parse(&cfg.to_string()).is_err());
    let mut hy = json!({"outbounds":[{"type":"hysteria2","server":"127.0.0.1",
        "server_port":8443,"password":"test","tls":{"enabled":true,"server_name":"localhost"}}]});
    assert!(Config::parse(&hy.to_string()).is_ok());
    hy["outbounds"][0]["fast_open"] = json!("true");
    assert!(Config::parse(&hy.to_string()).is_err());
}

#[tokio::test]
async fn probe_never_sends_before_confirmation() {
    timeout(Duration::from_secs(10), async {
        let fixture = Fixture::new();
        let engine = fixture.proxy("socks", true).await;
        let probe = engine.probe("hy", "127.0.0.1", 8080, b"hello", b"answer");
        let deny = async {
            let request = fixture.request().await;
            tokio::time::sleep(Duration::from_millis(30)).await;
            assert_eq!(engine.transferred_bytes(), (0, 0));
            request.reject().await.unwrap();
        };
        let (result, ()) = tokio::join!(probe, deny);
        assert_eq!(result.unwrap_err().kind(), io::ErrorKind::ConnectionRefused);
        assert_eq!(engine.transferred_bytes(), (0, 0));
        engine.shutdown().await;
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn delayed_first_read_does_not_restart_the_confirmation_deadline() {
    let fixture = Fixture::new();
    let client = fixture.client().await;
    let mut stream = client.open_tcp_fast("127.0.0.1:8080").await.unwrap();
    let _request = timeout(Duration::from_secs(5), fixture.request())
        .await
        .unwrap();
    tokio::time::pause();
    tokio::time::advance(Duration::from_secs(11)).await;
    let error = timeout(Duration::from_secs(1), stream.read_u8())
        .await
        .expect("confirmation deadline must include time before the first read")
        .unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::TimedOut);
    assert_eq!(
        stream.read_u8().await.unwrap_err().kind(),
        io::ErrorKind::ConnectionAborted
    );
}

#[tokio::test]
async fn parallel_streams_make_progress_across_half_close_and_backpressure() {
    const STREAMS: u8 = 12;
    const SIZE: usize = 1024 * 1024 + 17;
    timeout(Duration::from_secs(30), async {
        let fixture = Fixture::new();
        let client = fixture.client().await;
        let mut jobs = tokio::task::JoinSet::new();
        for id in 0..STREAMS {
            let client = client.clone();
            jobs.spawn(async move {
                let stream = if id % 2 == 0 {
                    client.open_tcp_fast("127.0.0.1:8080").await.unwrap()
                } else {
                    client.open_tcp("127.0.0.1:8080").await.unwrap()
                };
                let (mut reader, mut writer) = tokio::io::split(stream);
                let send = async {
                    let data = vec![id; SIZE];
                    writer.write_all(&data).await.unwrap();
                    writer.shutdown().await.unwrap();
                };
                let receive = async {
                    let mut data = Vec::new();
                    reader.read_to_end(&mut data).await.unwrap();
                    assert_eq!(data.len(), SIZE);
                    assert!(data.iter().all(|&b| b == id));
                };
                tokio::join!(send, receive);
            });
        }
        for _ in 0..STREAMS {
            let stream = fixture.request().await.accept().await.unwrap();
            jobs.spawn(async move {
                let (mut reader, mut writer) = tokio::io::split(stream);
                let copied = tokio::io::copy(&mut reader, &mut writer).await.unwrap();
                assert_eq!(copied, SIZE as u64);
                writer.shutdown().await.unwrap();
            });
        }
        while let Some(done) = jobs.join_next().await {
            done.unwrap();
        }
    })
    .await
    .unwrap();
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn multiple_udp_sockets_share_one_live_peer_limit() {
    timeout(Duration::from_secs(8), async {
        let (limit, current) = tokio::sync::watch::channel(1);
        let fixture = Fixture::with_server(|config| {
            assert!(config.clone().with_udp_sockets(0).is_err());
            assert!(config.clone().with_udp_sockets(17).is_err());
            Server::bind_with_peer_limit(
                "127.0.0.1:0".parse().unwrap(),
                config.with_udp_sockets(4).unwrap(),
                current,
            )
            .unwrap()
        });
        let first = fixture.client().await;
        for _ in 0..4 {
            assert!(fixture.client_config().connect().await.is_err());
        }
        limit.send(2).unwrap();
        let second = fixture.client().await;
        limit.send(1).unwrap();
        assert!(fixture.client_config().connect().await.is_err());
        for (i, client) in [first, second].iter().enumerate() {
            let mut stream = client.open_tcp_fast("127.0.0.1:8080").await.unwrap();
            let mut peer = fixture.request().await.accept().await.unwrap();
            peer.write_u8(i as u8).await.unwrap();
            peer.shutdown().await.unwrap();
            assert_eq!(stream.read_u8().await.unwrap() as usize, i);
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn three_backpressured_streams_leave_room_for_another_request() {
    // Stay below the individual 8 MiB credits. A slow application has not
    // consumed any payload, so only connection-level credit is relevant.
    const SIZE: usize = 7 * 1024 * 1024;
    timeout(Duration::from_secs(30), async {
        let fixture = Fixture::new();
        let client = fixture.client().await;
        let mut idle = Vec::new();
        for id in 0..3 {
            let (stream, peer) = tokio::join!(client.open_tcp("127.0.0.1:8080"), async {
                fixture.request().await.accept().await
            });
            let mut stream = stream.unwrap();
            let mut peer = peer.unwrap();
            let data = vec![id; SIZE];
            tokio::try_join!(peer.write_all(&data), stream.write_all(&data)).unwrap();
            idle.push((stream, peer));
        }
        let mut stream = client.open_tcp_fast("127.0.0.1:8080").await.unwrap();
        stream.write_all(b"ok").await.unwrap();
        let mut peer = fixture.request().await.accept().await.unwrap();
        let mut msg = [0; 2];
        peer.read_exact(&mut msg).await.unwrap();
        assert_eq!(&msg, b"ok");
        peer.write_all(b"hi").await.unwrap();
        stream.read_exact(&mut msg).await.unwrap();
        assert_eq!(&msg, b"hi");
        let mut data = vec![0; SIZE];
        for (i, (mut stream, mut peer)) in idle.into_iter().enumerate() {
            stream.read_exact(&mut data).await.unwrap();
            assert!(data.iter().all(|&b| usize::from(b) == i));
            peer.read_exact(&mut data).await.unwrap();
            assert!(data.iter().all(|&b| usize::from(b) == i));
        }
    })
    .await
    .unwrap();
}
