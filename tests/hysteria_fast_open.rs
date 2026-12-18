#![cfg(feature = "hysteria2-inbound")]

use hopium_core::{Config, Engine};
use hopium_hysteria2::{Client, ClientConfig, Request, Server, ServerConfig, TcpRequest};
use serde_json::json;
use std::{io, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpStream, UdpSocket},
    time::timeout,
};

struct Fixture {
    server: Server,
    cert: String,
    password: String,
}

fn credentials() -> (String, rcgen::KeyPair, String) {
    let key = rcgen::KeyPair::generate().unwrap();
    let mut params = rcgen::CertificateParams::new(vec!["localhost".into()]).unwrap();
    let now = rcgen::date_time_ymd(1970, 1, 1) + std::time::UNIX_EPOCH.elapsed().unwrap();
    params.not_before = now - Duration::from_secs(60);
    params.not_after = now + Duration::from_secs(600);
    let cert = params.self_signed(&key).unwrap().pem();
    let password = getrandom::u64().unwrap().to_string();
    (cert, key, password)
}

impl Fixture {
    fn new() -> Self {
        Self::with_server(|config| Server::bind("127.0.0.1:0".parse().unwrap(), config).unwrap())
    }

    fn with_server(bind: impl FnOnce(ServerConfig) -> Server) -> Self {
        let (cert, key, password) = credentials();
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
async fn one_server_listener_accepts_the_last_user_at_capacity() -> io::Result<()> {
    let (cert, key, prefix) = credentials();
    let mut passwords: Vec<_> = (0..1024).map(|i| format!("{prefix}-{i}")).collect();
    let inbound = |passwords: &[String]| {
        let users: Vec<_> = passwords.iter().map(|p| json!({"password":p})).collect();
        Config::parse(
            &json!({
                "optimisation":"server",
                "inbounds":[{
                    "type":"hysteria2", "listen":"127.0.0.1", "listen_port":0,
                    "users":users,
                    "tls":{"enabled":true, "certificate":cert, "key":key.serialize_pem()}
                }]
            })
            .to_string(),
        )
    };
    let engine = Engine::start(inbound(&passwords).unwrap()).await?;
    let port = engine.listeners()[0].1.port();
    let client = |password| {
        ClientConfig::new(
            "127.0.0.1".into(),
            port,
            "localhost".into(),
            password,
            Some(cert.clone()),
        )
    };
    let _last = client(passwords.last().unwrap().clone())?.connect().await?;
    let extra = format!("{prefix}-1024");
    assert!(client(extra.clone())?.connect().await.is_err());
    engine.shutdown().await;
    passwords.push(extra);
    assert!(inbound(&passwords).is_err());
    assert!(ServerConfig::new(&cert, &key.serialize_pem(), passwords).is_err());
    Ok(())
}

#[tokio::test]
async fn cloned_configs_start_independent_hysteria_clients_and_listeners() -> io::Result<()> {
    let (cert, key, password) = credentials();
    let parse = |value: serde_json::Value| Config::parse(&value.to_string()).unwrap();
    let servers = parse(json!({"inbounds":[{
        "type":"hysteria2", "listen":"127.0.0.1", "listen_port":0,
        "users":[{"password":password}],
        "tls":{"enabled":true, "certificate":cert, "key":key.serialize_pem()}
    }]}));
    timeout(Duration::from_secs(10), async {
        let (one, two) = tokio::try_join!(Engine::start(servers.clone()), Engine::start(servers))?;
        assert_ne!(one.listeners()[0].1, two.listeners()[0].1);
        let outbound = |engine: &Engine, tag: &str| {
            json!({
                "type":"hysteria2", "tag":tag, "server":"127.0.0.1",
                "server_port":engine.listeners()[0].1.port(), "password":password,
                "tls":{"enabled":true,"server_name":"localhost","certificate":cert}
            })
        };
        let clients = parse(json!({"outbounds":[outbound(&one, "a"),outbound(&two, "b")]}));
        let (first, second) =
            tokio::try_join!(Engine::start(clients.clone()), Engine::start(clients))?;
        let origin = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let port = origin.local_addr()?.port();
        let check = async |client: &Engine, tag: &str| {
            let echo = async {
                let (mut socket, _) = origin.accept().await?;
                let value = socket.read_u8().await?;
                socket.write_u8(value).await
            };
            let data = tag.as_bytes();
            tokio::try_join!(client.probe(tag, "127.0.0.1", port, data, data), echo)?;
            Ok::<_, io::Error>(())
        };
        check(&first, "a").await?;
        check(&second, "b").await?;
        first.shutdown().await;
        one.shutdown().await;
        check(&second, "b").await?;
        second.shutdown().await;
        two.shutdown().await;
        Ok::<_, io::Error>(())
    })
    .await?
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

        // The first stream has filled the short-path budget and its
        // receiver has not started yet. A second request must still be
        // able to write in both directions. The original tail stays owned.
        {
            let mut other = client.open_tcp_fast("127.0.0.1:8080").await.unwrap();
            let mut peer = fixture.request().await.accept().await.unwrap();
            other.write_all(b"ping").await.unwrap();
            let mut bytes = [0; 4];
            peer.read_exact(&mut bytes).await.unwrap();
            assert_eq!(&bytes, b"ping");
            peer.write_all(b"pong").await.unwrap();
            other.read_exact(&mut bytes).await.unwrap();
            assert_eq!(&bytes, b"pong");
        }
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

#[tokio::test]
async fn udp_replies_follow_the_source_across_ports_and_address_families() {
    timeout(Duration::from_secs(10), async {
        let (cert, key, password) = credentials();
        let config = json!({
            "inbounds":[{"type":"hysteria2","listen":"127.0.0.1","listen_port":0,
                "users":[{"password":password}],
                "tls":{"enabled":true,"certificate":cert,"key":key.serialize_pem()}}]
        });
        let server = Engine::start(Config::parse(&config.to_string()).unwrap())
            .await
            .unwrap();
        let client = ClientConfig::new(
            "127.0.0.1".into(),
            server.listeners()[0].1.port(),
            "localhost".into(),
            password,
            Some(cert),
        )
        .unwrap()
        .connect()
        .await
        .unwrap();
        let mut session = client.open_udp().unwrap();
        let a = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let b = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let c = UdpSocket::bind("[::1]:0").await.unwrap();
        let mut buf = [0; 8192];
        // Repeated origins exercise reuse. Alternating sources must never
        // inherit an older reply's port, including during reassembly.
        let mut total = 0;
        for (i, socket) in [&a, &a, &b, &a, &c, &c, &b, &c, &a].into_iter().enumerate() {
            let origin = socket.local_addr().unwrap().to_string();
            let bytes = vec![i as u8; [160, 4096, 160][i % 3]];
            session.send(&origin, &bytes).unwrap();
            let (len, peer) = socket.recv_from(&mut buf).await.unwrap();
            assert_eq!(bytes, &buf[..len]);
            buf[0] ^= 0xff;
            assert_eq!(socket.send_to(&buf[..len], peer).await.unwrap(), len);
            if i % 2 == 0 {
                let (source, reply) = session.recv().await.unwrap();
                assert_eq!(source, origin);
                assert_eq!(reply, &buf[..len]);
            } else {
                let (source, reply) = session.recv_authority().await.unwrap();
                assert_eq!(source.as_str(), origin);
                assert_eq!(reply, &buf[..len]);
            }
            total += len as u64;
        }
        assert_eq!(server.transferred_bytes(), (total, total));
        server.shutdown().await;
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn rotation_reuses_slots_after_the_old_connections_close() -> io::Result<()> {
    timeout(Duration::from_secs(8), async {
        // Scale 1000 old peers + 100 reconnects down to 40 + 4.
        let fixture = Fixture::with_server(|cfg| {
            Server::bind_with_peer_limit(
                "127.0.0.1:0".parse().unwrap(),
                cfg,
                tokio::sync::watch::channel(41).1,
            )
            .unwrap()
        });
        let config = fixture.client_config();
        let mut old = Vec::new();
        for _ in 0..40 {
            old.push(config.connect().await?);
        }
        let attempts = futures_util::future::join_all((0..4).map(|_| config.connect())).await;
        let mut new: Vec<_> = attempts.into_iter().flatten().collect();
        assert_eq!(new.len(), 1);
        old.truncate(36);
        // Connection close reaches the peer asynchronously.
        while new.len() < 5 {
            match config.connect().await {
                Ok(client) => new.push(client),
                Err(_) => tokio::time::sleep(Duration::from_millis(10)).await,
            }
        }
        assert!(config.connect().await.is_err());
        for client in [&old[0], &new[4]] {
            let mut local = client.open_tcp_fast("127.0.0.1:8080").await?;
            let mut remote = fixture.request().await.accept().await?;
            local.write_all(b"ok").await?;
            local.shutdown().await?;
            let mut received = Vec::new();
            remote.read_to_end(&mut received).await?;
            assert_eq!(received, b"ok");
        }
        Ok(())
    })
    .await?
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

#[tokio::test]
async fn udp_burst_budget_follows_new_peers_only() {
    use hopium_hysteria2::ServerLimits;

    timeout(Duration::from_secs(8), async {
        let limits = |udp_burst| ServerLimits {
            peers: 8,
            udp_burst,
        };
        let (profile, current) = tokio::sync::watch::channel(limits(false));
        let fixture = Fixture::with_server(|config| {
            Server::bind_with_limits("127.0.0.1:0".parse().unwrap(), config, move || {
                *current.borrow()
            })
            .unwrap()
        });
        let first = fixture.client().await;
        profile.send(limits(true)).unwrap();
        let second = fixture.client().await;
        profile.send(limits(false)).unwrap();
        let third = fixture.client().await;
        for (client, expected) in [(&first, 16), (&second, 64), (&third, 16), (&second, 64)] {
            let mut session = client.open_udp().unwrap();
            assert_eq!(session.normal_queue_limit(), 16);
            session.send("127.0.0.1:53", &[7; 1152]).unwrap();
            let Request::Udp(mut peer) = fixture.server.accept().await.unwrap() else {
                panic!("expected UDP");
            };
            assert_eq!(peer.normal_queue_limit(), expected);
            let (origin, payload) = peer.recv().await.unwrap();
            assert_eq!(payload, [7; 1152]);
            peer.send(&origin, &payload).unwrap();
            assert_eq!(session.recv().await.unwrap(), (origin, payload));
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn pool_reservations_release_on_cancel_and_do_not_retry_rejections() {
    timeout(Duration::from_secs(8), async {
        let fixture = Fixture::new();
        let clients = [fixture.client().await, fixture.client().await];
        let open = || Client::open_tcp_on_any(&clients, "127.0.0.1:8080", false);
        {
            let mut opening = std::pin::pin!(open());
            let request = tokio::select! {
                _ = &mut opening => panic!("a normal open must wait for confirmation"),
                request = fixture.request() => request,
            };
            assert_eq!(clients[0].active_tcp_streams(), 1);
            assert_eq!(clients[1].active_tcp_streams(), 0);
            drop(request);
        }
        assert_eq!(clients[0].active_tcp_streams(), 0);
        let (result, ()) = tokio::join!(open(), async {
            fixture.request().await.reject().await.unwrap();
        });
        assert_eq!(
            result.err().unwrap().kind(),
            io::ErrorKind::ConnectionRefused
        );
        assert!(
            clients
                .iter()
                .all(|client| client.active_tcp_streams() == 0)
        );
        assert!(
            timeout(Duration::from_millis(100), fixture.server.accept())
                .await
                .is_err()
        );
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn pool_skips_an_exhausted_quic_connection_without_sending_twice() {
    timeout(Duration::from_secs(10), async {
        let fixture = Fixture::new();
        let clients = [fixture.client().await, fixture.client().await];
        let mut held = Vec::new();
        // Keep both halves open until the real QUIC peer stops granting new
        // bidirectional streams. The authentication stream may also count.
        for _ in 0..70 {
            let Ok(result) = timeout(
                Duration::from_millis(150),
                clients[0].open_tcp_fast("127.0.0.1:8080"),
            )
            .await
            else {
                break;
            };
            held.push((result.unwrap(), fixture.request().await));
        }
        assert!(
            (62..=64).contains(&held.len()),
            "unexpected credit {}",
            held.len()
        );
        let open = |clients| Client::open_tcp_on_any(clients, "127.0.0.1:8080", true);
        {
            let mut blocked = std::pin::pin!(open(&clients[..1]));
            assert!(futures_util::poll!(&mut blocked).is_pending());
        }
        let mut stream = open(&clients).await.unwrap();
        let mut peer = fixture.request().await.accept().await.unwrap();
        assert_eq!(clients[0].active_tcp_streams(), held.len());
        assert_eq!(clients[1].active_tcp_streams(), 1);
        stream.write_all(b"one").await.unwrap();
        stream.shutdown().await.unwrap();
        let mut data = Vec::new();
        peer.read_to_end(&mut data).await.unwrap();
        assert_eq!(data, b"one");
        peer.write_all(b"reply").await.unwrap();
        peer.shutdown().await.unwrap();
        data.clear();
        stream.read_to_end(&mut data).await.unwrap();
        assert_eq!(data, b"reply");
        drop(stream);
        drop(held);
        assert!(
            clients
                .iter()
                .all(|client| client.active_tcp_streams() == 0)
        );
        assert!(
            timeout(Duration::from_millis(100), fixture.server.accept())
                .await
                .is_err()
        );
    })
    .await
    .unwrap();
}

async fn check_primary_udp(engine: &Engine, fixture: &Fixture) {
    let proxy = engine.listeners()[0].1;
    let mut control = TcpStream::connect(proxy).await.unwrap();
    control
        .write_all(&[5, 1, 0, 5, 3, 0, 1, 0, 0, 0, 0, 0, 0])
        .await
        .unwrap();
    let mut reply = [0; 12];
    control.read_exact(&mut reply).await.unwrap();
    assert_eq!(&reply[..6], &[5, 0, 5, 0, 0, 1]);
    let relay = (proxy.ip(), u16::from_be_bytes([reply[10], reply[11]]));
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let packet = [0, 0, 0, 1, 127, 0, 0, 1, 31, 144, 42];
    socket.send_to(&packet, relay).await.unwrap();
    let Request::Udp(mut peer) = fixture.server.accept().await.unwrap() else {
        panic!("expected UDP on the original connection");
    };
    // Only the first peer is given the smaller budget by the fixture.
    assert_eq!(peer.normal_queue_limit(), 16);
    let (dst, data) = peer.recv().await.unwrap();
    assert_eq!(dst, "127.0.0.1:8080");
    assert_eq!(data, [42]);
    peer.send(&dst, &data).unwrap();
    let mut buf = [0; 32];
    let n = socket.recv(&mut buf).await.unwrap();
    assert_eq!(&buf[..n], &packet);
    drop(control);
}

#[tokio::test]
async fn pool_tracks_tcp_reservations_separately_from_udp_and_client_handles() {
    let fixture = Fixture::new();
    let client = fixture.client().await;
    assert!(client.is_unused());
    let other = client.clone();
    assert!(!client.is_unused());
    drop(other);
    let udp = client.open_udp().unwrap();
    assert_eq!(client.active_tcp_streams(), 0);
    assert!(!client.is_unused());
    drop(udp);
    let reservation = Client::reserve_tcp_on_any(std::slice::from_ref(&client))
        .await
        .unwrap();
    assert_eq!(client.active_tcp_streams(), 1);
    assert!(!client.is_unused());
    tokio::time::pause();
    tokio::time::advance(Duration::from_secs(11)).await;
    let result = reservation.open("127.0.0.1:8080", true).await;
    assert_eq!(result.err().unwrap().kind(), io::ErrorKind::TimedOut);
    assert_eq!(client.active_tcp_streams(), 0);
    assert!(client.is_unused());
}

#[tokio::test]
async fn pool_preserves_server_first_protocols_after_client_fin() {
    timeout(Duration::from_secs(8), async {
        let fixture = Fixture::new();
        let engine = fixture.proxy("socks", false).await;
        let mut local = TcpStream::connect(engine.listeners()[0].1).await.unwrap();
        local
            .write_all(&[5, 1, 0, 5, 1, 0, 1, 127, 0, 0, 1, 31, 144])
            .await
            .unwrap();
        local.shutdown().await.unwrap();
        let mut peer = fixture.request().await.accept().await.unwrap();
        peer.write_all(b"greeting").await.unwrap();
        peer.shutdown().await.unwrap();
        let mut data = Vec::new();
        local.read_to_end(&mut data).await.unwrap();
        assert_eq!(&data[..4], &[5, 0, 5, 0]);
        assert_eq!(&data[12..], b"greeting");
        engine.shutdown().await;
    })
    .await
    .unwrap();
}

async fn reset_waiting_socks_request(engine: &Engine) {
    // The setup has already consumed all peer credit. This destination
    // must not appear at the server after the other streams are released.
    let mut cancelled = TcpStream::connect(engine.listeners()[0].1).await.unwrap();
    cancelled
        .write_all(&[5, 1, 0, 5, 1, 0, 1, 127, 0, 0, 1, 31, 145])
        .await
        .unwrap();
    let mut method = [0; 2];
    cancelled.read_exact(&mut method).await.unwrap();
    assert_eq!(method, [5, 0]);
    tokio::time::sleep(Duration::from_millis(40)).await;
    socket2::SockRef::from(&cancelled)
        .set_linger(Some(Duration::ZERO))
        .unwrap();
    drop(cancelled);
    tokio::time::sleep(Duration::from_millis(40)).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn pool_only_grows_for_unlimited_parallel_server_traffic() {
    use hopium_hysteria2::ServerLimits;
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    };

    timeout(Duration::from_secs(30), async {
        for (profile, limit, bandwidth, requests, expected, wait_for_credit) in [
            ("client", 8, 0, 66, 1, true),
            ("server", 8, 0, 8, 1, false),
            ("server", 8, 0, 66, 2, false),
            ("server", 8, 32, 66, 1, true),
            ("server", 1, 0, 66, 2, true),
        ] {
            let count = Arc::new(AtomicUsize::new(0));
            let attempts = count.clone();
            let fixture = Fixture::with_server(|config| {
                Server::bind_with_limits("127.0.0.1:0".parse().unwrap(), config, move || {
                    let extra = attempts.fetch_add(1, Ordering::Relaxed) != 0;
                    ServerLimits { peers: limit, udp_burst: extra }
                }).unwrap()
            });
            let config = json!({
                "optimisation":profile,
                "inbounds":[{"type":"socks","listen":"127.0.0.1","listen_port":0}],
                "outbounds":[{"type":"hysteria2","tag":"hy","server":"127.0.0.1",
                    "server_port":fixture.server.local_addr().unwrap().port(),"password":fixture.password,
                    "up_mbps":bandwidth,
                    "tls":{"enabled":true,"server_name":"localhost","certificate":fixture.cert}}]
            });
            let engine = Engine::start(Config::parse(&config.to_string()).unwrap()).await.unwrap();
            let mut active = Vec::new();
            let mut waited = false;
            for index in 0..requests {
                let mut socket = TcpStream::connect(engine.listeners()[0].1).await.unwrap();
                socket.write_all(&[5, 1, 0, 5, 1, 0, 1, 127, 0, 0, 1, 31, 144]).await.unwrap();
                let request = if wait_for_credit && index >= 62 && !waited {
                    match timeout(Duration::from_millis(250), fixture.request()).await {
                        Ok(req) => req,
                        Err(_) => {
                            // A rate cap, a single-session profile or a peer
                            // refusal must leave the original streams usable.
                            assert_eq!(count.load(Ordering::Relaxed), expected);
                            waited = true;
                            reset_waiting_socks_request(&engine).await;
                            active.clear();
                            fixture.request().await
                        }
                    }
                } else {
                    fixture.request().await
                };
                let mut peer = request.accept().await.unwrap();
                let mut reply = [0; 12];
                socket.read_exact(&mut reply).await.unwrap();
                assert_eq!(&reply[..4], &[5, 0, 5, 0]);
                peer.write_u8(index).await.unwrap();
                assert_eq!(socket.read_u8().await.unwrap(), index);
                if index == 0 {
                    assert_eq!(count.load(Ordering::Relaxed), 1);
                }
                active.push((socket, peer));
            }
            assert_eq!(waited, wait_for_credit);
            check_primary_udp(&engine,&fixture).await;
            if waited {
                assert!(timeout(Duration::from_millis(100),fixture.server.accept()).await.is_err());
            }
            // Even a four-worker runtime should not open spare connections
            // for ordinary concurrency when the peer still has credit.
            assert_eq!(count.load(Ordering::Relaxed), expected, "{profile}/{limit}/{bandwidth}");
            for (index, (mut socket, mut peer)) in active.into_iter().enumerate() {
                socket.write_u8(index as u8).await.unwrap();
                assert_eq!(peer.read_u8().await.unwrap(), index as u8);
            }
            engine.shutdown().await;
        }
    }).await.unwrap();
}

#[tokio::test]
async fn quic_fallback_after_two_silent_peers_releases_losing_sockets() -> io::Result<()> {
    let lab = Fixture::new();
    let a = UdpSocket::bind("127.0.0.1:0").await?;
    let b = UdpSocket::bind("127.0.0.1:0").await?;
    let server = lab.server.local_addr()?;
    let sockets = std::sync::Mutex::new(Vec::new());
    let until = tokio::time::Instant::now() + Duration::from_secs(3);
    let (_client, addr, path) = lab
        .client_config()
        .connect_candidates_until(
            [(a.local_addr()?, 1), (b.local_addr()?, 2), (server, 3)],
            until,
            |_, path| {
                let socket = std::net::UdpSocket::bind("127.0.0.1:0")?;
                socket.set_nonblocking(true)?;
                if *path != 3 {
                    sockets.lock().unwrap().push(socket.local_addr()?);
                }
                Ok(socket)
            },
        )
        .await?;
    assert_eq!((addr, path), (server, 3));
    assert!(tokio::time::Instant::now() < until);
    let sockets = sockets.into_inner().unwrap();
    assert_eq!(sockets.len(), 2);
    // Quinn may keep a closed endpoint around for the drain timeout.
    timeout(Duration::from_secs(5), async {
        for addr in sockets {
            while std::net::UdpSocket::bind(addr).is_err() {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        }
    })
    .await?;
    Ok(())
}

#[test]
fn receive_window_bounds_match_for_profiles_and_library_builders() -> io::Result<()> {
    const LIMIT: u32 = 256 * 1024;
    let (cert, key, password) = credentials();
    let server = ServerConfig::new(&cert, &key.serialize_pem(), vec![password.clone()])?;
    let client = ClientConfig::new(
        "127.0.0.1".into(),
        443,
        "localhost".into(),
        password.clone(),
        Some(cert.clone()),
    )?;
    for (bytes, valid) in [
        (0, false),
        (LIMIT - 1, false),
        (LIMIT, true),
        (16 * 1024 * 1024, true),
        (32 * 1024 * 1024, true),
        (32 * 1024 * 1024 + 1, false),
    ] {
        let inbound = json!({"inbounds":[{
            "type":"hysteria2", "listen":"127.0.0.1", "listen_port":0,
            "users":[{"password":password}],
            "tls":{"enabled":true, "certificate":cert, "key":key.serialize_pem()},
            "quic_stream_receive_window":bytes
        }]});
        assert_eq!(Config::parse(&inbound.to_string()).is_ok(), valid);
        for field in ["quic_receive_window", "quic_stream_receive_window"] {
            let outbound = json!({"outbounds":[{
                "type":"hysteria2", "server":"127.0.0.1", "server_port":443,
                "password":password, "tls":{"enabled":true, "server_name":"localhost"},
                (field):bytes
            }]});
            assert_eq!(
                Config::parse(&outbound.to_string()).is_ok(),
                valid,
                "{field}"
            );
        }
        assert_eq!(
            client.clone().with_quic_receive_window(bytes).is_ok(),
            valid
        );
        assert_eq!(
            client
                .clone()
                .with_quic_stream_receive_window(bytes)
                .is_ok(),
            valid
        );
        assert_eq!(
            server
                .clone()
                .with_quic_stream_receive_window(bytes)
                .is_ok(),
            valid
        );
    }
    let direct = json!({"outbounds":[{"type":"direct", "quic_stream_receive_window":262144}]});
    assert!(Config::parse(&direct.to_string()).is_err());
    Ok(())
}

#[tokio::test]
async fn handshake_limits_unread_data_in_each_direction() -> io::Result<()> {
    const SMALL: u32 = 256 * 1024;
    async fn transfer(
        mut writer: hopium_hysteria2::Stream,
        mut reader: hopium_hysteria2::Stream,
        limit: u32,
    ) -> io::Result<()> {
        // Queue synchronously, before either the peer or its QUIC driver
        // can run. Both test windows fit inside the short-path send budget.
        let body: Vec<_> = (0..SMALL * 3).map(|i| (i % 251) as u8).collect();
        let mut sent = 0;
        loop {
            let mut write = std::pin::pin!(writer.write(&body[sent..]));
            match futures_util::poll!(&mut write) {
                std::task::Poll::Ready(n) => {
                    let n = n?;
                    assert_ne!(n, 0);
                    sent += n;
                    assert!(sent <= limit as usize, "accepted {sent} bytes");
                }
                std::task::Poll::Pending => break,
            }
        }
        // The request or response header and HTTP/3 control streams
        // consume a small amount of the advertised credit.
        assert!(sent > limit as usize - 4096, "only {sent} bytes");
        let mut received = Vec::new();
        tokio::try_join!(
            async {
                writer.write_all(&body[sent..]).await?;
                writer.shutdown().await
            },
            reader.read_to_end(&mut received)
        )?;
        assert_eq!(received, body);
        Ok(())
    }

    timeout(Duration::from_secs(10), async {
        for (down, up, connection) in [
            (SMALL, 2 * SMALL, 4 * SMALL),
            (2 * SMALL, SMALL, 4 * SMALL),
            (2 * SMALL, 2 * SMALL, SMALL),
        ] {
            let fixture = Fixture::with_server(|cfg| {
                Server::bind(
                    "127.0.0.1:0".parse().unwrap(),
                    cfg.with_quic_stream_receive_window(up).unwrap(),
                )
                .unwrap()
            });
            for upload in [true, false] {
                let client = fixture
                    .client_config()
                    .with_quic_receive_window(connection)?
                    .with_quic_stream_receive_window(down)?
                    .connect()
                    .await?;
                let local = client.open_tcp_fast("127.0.0.1:8080").await?;
                let remote = fixture.request().await.accept().await?;
                if upload {
                    transfer(local, remote, up).await?;
                } else {
                    transfer(remote, local, down.min(connection)).await?;
                }
            }
        }
        Ok(())
    })
    .await?
}

#[test]
fn receive_buffer_is_a_linux_only_hysteria_outbound_option() {
    let mut profile = json!({"outbounds":[{
        "type":"hysteria2", "server":"127.0.0.1", "server_port":443,
        "password":"fixture", "tls":{"enabled":true, "server_name":"localhost"},
        "udp_receive_buffer_size":1048576
    }]});
    assert_eq!(
        Config::parse(&profile.to_string()).is_ok(),
        cfg!(target_os = "linux")
    );
    for rejected in [0, 1_073_741_824] {
        profile["outbounds"][0]["udp_receive_buffer_size"] = json!(rejected);
        assert!(Config::parse(&profile.to_string()).is_err());
    }
    profile["outbounds"][0] = json!({"type":"direct", "udp_receive_buffer_size":65536});
    assert!(Config::parse(&profile.to_string()).is_err());
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn client_preserves_the_provided_socket_unless_rx_is_explicit() -> io::Result<()> {
    let lab = Fixture::new();
    for invalid in [0, 1_073_741_824] {
        assert!(
            lab.client_config()
                .with_udp_receive_buffer_size(invalid)
                .is_err()
        );
    }
    for requested in [None, Some(65536)] {
        let socket = std::net::UdpSocket::bind("127.0.0.1:0")?;
        socket.set_nonblocking(true)?;
        let probe = socket.try_clone()?;
        let actual = socket2::SockRef::from(&probe);
        actual.set_recv_buffer_size(196608)?;
        let original = actual.recv_buffer_size()?;
        let tx = actual.send_buffer_size()?;
        let mut cfg = lab.client_config();
        let expected = if let Some(bytes) = requested {
            cfg = cfg.with_udp_receive_buffer_size(bytes)?;
            let control = std::net::UdpSocket::bind("127.0.0.1:0")?;
            let other = socket2::SockRef::from(&control);
            other.set_recv_buffer_size(bytes)?;
            other.recv_buffer_size()?
        } else {
            original
        };
        let client = cfg.connect_on(lab.server.local_addr()?, socket).await?;
        assert!(!client.is_closed());
        assert_eq!(actual.recv_buffer_size()?, expected);
        assert_eq!(actual.send_buffer_size()?, tx);
    }
    Ok(())
}

#[tokio::test]
async fn listener_stream_budget_is_bounded_and_only_changes_on_restart() -> io::Result<()> {
    use hopium_core::Apply;
    const MIB: usize = 1024 * 1024;
    let (cert, key, password) = credentials();
    let make = |bytes, window| {
        Config::parse(
            &json!({"inbounds":[{
                "type":"hysteria2", "listen":"127.0.0.1", "listen_port":0,
                "users":[{"password":password}],
                "tls":{"enabled":true, "certificate":cert, "key":key.serialize_pem()},
                "stream_send_budget":bytes, "quic_stream_receive_window":window
            }]})
            .to_string(),
        )
    };
    for rejected in [0, 16 * MIB, 32 * MIB - 1, 256 * MIB + 1] {
        assert!(make(rejected, 8 * MIB).is_err());
    }
    let engine = Engine::start(make(32 * MIB, 8 * MIB).unwrap()).await?;
    assert_eq!(
        engine.apply(make(32 * MIB, 8 * MIB).unwrap()).await?,
        Apply::Applied(2)
    );
    for other in [64, 96, 128, 256] {
        assert_eq!(
            engine.apply(make(other * MIB, 8 * MIB).unwrap()).await?,
            Apply::RestartRequired
        );
        assert_eq!(engine.status().revision, 2);
    }
    assert_eq!(
        engine.apply(make(32 * MIB, 16 * MIB).unwrap()).await?,
        Apply::RestartRequired
    );
    assert_eq!(engine.status().revision, 2);
    engine.shutdown().await;
    Ok(())
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn explicit_udp_listener_options_validate_and_need_a_restart() -> io::Result<()> {
    use hopium_core::Apply;
    let (cert, key, password) = credentials();
    let mut raw = json!({"optimisation":"server", "inbounds":[{
        "type":"hysteria2","listen":"127.0.0.1","listen_port":0,
        "users":[{"password":password}],
        "tls":{"enabled":true,"certificate":cert,"key":key.serialize_pem()},
        "udp_sockets":2,"udp_receive_buffer_size":65536,"udp_send_buffer_size":131072,
        "udp_receive_thread":true
    }]});
    let engine = Engine::start(Config::parse(&raw.to_string()).unwrap()).await?;
    assert_eq!(
        engine
            .apply(Config::parse(&raw.to_string()).unwrap())
            .await?,
        Apply::Applied(2)
    );
    raw["inbounds"][0]["udp_sockets"] = json!(1);
    assert_eq!(
        engine
            .apply(Config::parse(&raw.to_string()).unwrap())
            .await?,
        Apply::RestartRequired
    );
    raw["inbounds"][0]["udp_sockets"] = json!(2);
    raw["inbounds"][0]["udp_receive_buffer_size"] = json!(32768);
    assert_eq!(
        engine
            .apply(Config::parse(&raw.to_string()).unwrap())
            .await?,
        Apply::RestartRequired
    );
    raw["inbounds"][0]["udp_receive_buffer_size"] = json!(65536);
    raw["inbounds"][0]["udp_receive_thread"] = json!(false);
    assert_eq!(
        engine
            .apply(Config::parse(&raw.to_string()).unwrap())
            .await?,
        Apply::RestartRequired
    );
    assert_eq!(engine.status().revision, 2);
    engine.shutdown().await;
    for (field, value) in [
        ("udp_sockets", 0),
        ("udp_sockets", 17),
        ("udp_receive_buffer_size", 0),
        ("udp_send_buffer_size", 1_073_741_824),
        ("udp_receive_thread", 1),
    ] {
        let mut invalid = raw.clone();
        invalid["inbounds"][0][field] = json!(value);
        assert!(Config::parse(&invalid.to_string()).is_err());
    }
    Ok(())
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn one_receive_thread_serves_independent_listeners_and_stops_after_the_last() -> io::Result<()>
{
    use std::sync::Arc;
    let receiver = Arc::new(hopium_hysteria2::UdpReceiver::new()?);
    let weak = Arc::downgrade(&receiver);
    let bind = |config: ServerConfig| {
        let config = config
            .with_udp_sockets(4)
            .unwrap()
            .with_udp_receiver(receiver.clone());
        Server::bind("127.0.0.1:0".parse().unwrap(), config).unwrap()
    };
    let a = Fixture::with_server(bind);
    let b = Fixture::with_server(bind);
    let addrs = [a.server.local_addr()?, b.server.local_addr()?];
    assert_ne!(addrs[0], addrs[1]);
    drop(receiver);
    async fn exchange(f: &Fixture) -> io::Result<()> {
        let client = f.client_config().connect().await?;
        let mut stream = client.open_tcp_fast("127.0.0.1:8080").await?;
        stream.write_all(b"hello").await?;
        stream.shutdown().await?;
        let mut remote = f.request().await.accept().await?;
        let mut request = Vec::new();
        remote.read_to_end(&mut request).await?;
        assert_eq!(request, b"hello");
        remote.write_all(b"ack").await?;
        remote.shutdown().await?;
        let mut reply = Vec::new();
        stream.read_to_end(&mut reply).await?;
        assert_eq!(reply, b"ack");
        let mut datagrams = client.open_udp()?;
        datagrams.send("127.0.0.1:8080", &[5; 4096])?;
        let Request::Udp(mut incoming) = f.server.accept().await? else {
            panic!("expected UDP on the same connection");
        };
        let (origin, payload) = incoming.recv().await?;
        assert_eq!(payload, [5; 4096]);
        incoming.send(&origin, &payload)?;
        assert_eq!(datagrams.recv().await?, (origin, payload));
        Ok(())
    }
    timeout(Duration::from_secs(8), async {
        tokio::try_join!(exchange(&a), exchange(&b))?;
        drop(a);
        assert!(weak.upgrade().is_some());
        exchange(&b).await?;
        drop(b);
        while weak.upgrade().is_some()
            || addrs
                .iter()
                .any(|addr| std::net::UdpSocket::bind(addr).is_err())
        {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        Ok::<_, io::Error>(())
    })
    .await??;
    Ok(())
}

#[tokio::test]
async fn quic_peer_limit_reloads_independent_listeners() -> io::Result<()> {
    timeout(Duration::from_secs(10), Box::pin(check_peer_reload())).await?
}

async fn check_peer_reload() -> io::Result<()> {
    use hopium_core::{Apply, Control};
    async fn eventually(c: &ClientConfig) -> io::Result<Client> {
        timeout(Duration::from_secs(2), async {
            loop {
                if let Ok(peer) = c.connect().await {
                    return Ok(peer);
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await?
    }

    let (cert, key, password) = credentials();
    let listener = |tag: &str, n: usize| {
        let mut item = json!({"type":"hysteria2","listen":"127.0.0.1","listen_port":0,"tag":tag,
                "users":[{"password":password}],"tls":{"enabled":true,"certificate":cert,"key":key.serialize_pem()},
                "quic_peer_limit":n});
        if cfg!(target_os = "linux") {
            item["udp_sockets"] = json!(2);
        }
        item
    };
    let mut doc = json!({"inbounds":[listener("first",1),{"type":"socks","tag":"middle","listen_port":0},listener("second",2)],
            "outbounds":[{"type":"direct","tag":"local"}],"route":{"final":"local"}});
    let parse = |v: &serde_json::Value| Config::parse(&v.to_string()).unwrap();
    let engine = Engine::start(parse(&doc)).await?;
    let original = engine.listeners().to_vec();
    let client = |i: usize, auth: String| {
        ClientConfig::new(
            "127.0.0.1".into(),
            original[i].1.port(),
            "localhost".into(),
            auth,
            Some(cert.clone()),
        )
    };
    let a = client(0, password.clone())?;
    let b = client(2, password.clone())?;
    let rejected = client(0, format!("{password}-wrong"))?.connect().await;
    assert_eq!(
        rejected.err().unwrap().kind(),
        io::ErrorKind::PermissionDenied
    );
    let first = eventually(&a).await?;
    assert!(a.connect().await.is_err());
    let other = b.connect().await?;
    let other2 = b.connect().await?;
    assert!(b.connect().await.is_err());
    let target = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let addr = target.local_addr()?.to_string();
    let mut stream = first.open_tcp(&addr).await?;
    let (mut origin, _) = target.accept().await?;
    let _same_connection = first.open_tcp(&addr).await?;
    let _second_origin = target.accept().await?;
    doc["inbounds"][0]["quic_peer_limit"] = json!(2);
    assert_eq!(
        engine.apply_revision(parse(&doc), Some(1)).await?,
        Apply::Applied(2)
    );
    let added = a.connect().await?;
    assert!(a.connect().await.is_err());
    doc["optimisation"] = json!("server");
    doc["inbounds"][0]["quic_peer_limit"] = json!(1);
    assert_eq!(engine.apply(parse(&doc)).await?, Apply::Applied(3));
    assert!(a.connect().await.is_err());
    assert!(!added.is_closed() && !other.is_closed() && !other2.is_closed());
    origin.write_all(b"ok").await?;
    let mut reply = [0; 2];
    stream.read_exact(&mut reply).await?;
    assert_eq!(&reply, b"ok");
    drop(added);
    let mut failed = doc.clone();
    failed["inbounds"][0]["quic_peer_limit"] = json!(4);
    failed["inbounds"][2]["quic_peer_limit"] = json!(4);
    assert!(
        engine
            .apply_revision(parse(&failed), Some(2))
            .await
            .is_err()
    );
    let invalid = Control {
        selectors: [("missing".into(), "missing".into())].into(),
        ..Default::default()
    };
    assert!(
        engine
            .apply_controlled(parse(&failed), Some(3), invalid)
            .await
            .is_err()
    );
    failed["inbounds"][2]["quic_stream_receive_window"] = json!(262144);
    assert_eq!(engine.apply(parse(&failed)).await?, Apply::RestartRequired);
    assert_eq!(engine.status().revision, 3);
    assert!(a.connect().await.is_err() && b.connect().await.is_err());
    drop((stream, _same_connection, first));
    let _admitted = eventually(&a).await?;
    assert!(a.connect().await.is_err());
    doc["inbounds"][0]
        .as_object_mut()
        .unwrap()
        .remove("quic_peer_limit");
    assert_eq!(engine.apply(parse(&doc)).await?, Apply::Applied(4));
    let _extra = a.connect().await?;
    assert!(b.connect().await.is_err());
    assert_eq!(engine.listeners(), original);
    engine.shutdown().await;
    Ok(())
}
