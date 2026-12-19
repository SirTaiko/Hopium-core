use hopium_core::options::*;
use hopium_core::{Apply, Config, Engine, Mode};
use std::{io, net::SocketAddr, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream, UdpSocket},
    time::timeout,
};

fn local() -> SocketAddr {
    ([127, 0, 0, 1], 0).into()
}

fn direct_rule() -> Rule {
    Rule::new(
        Traffic {
            mode: Some(Mode::Direct),
            ..Default::default()
        },
        Action::Route("direct".into()),
    )
}

fn cfg(interrupt: bool, deny: bool) -> Config {
    let mut rules = vec![direct_rule()];
    if deny {
        rules.push(Rule::new(
            Traffic {
                networks: vec![Network::Tcp],
                ..Default::default()
            },
            Action::Reject,
        ));
    }
    Config::builder()
        .inbound("test", Inbound::socks(local()))
        .outbound(
            "choice",
            Outbound::Selector(Selector {
                members: vec!["direct".into(), "deny".into()],
                interrupt_existing: interrupt,
                ..Default::default()
            }),
        )
        .outbound("deny", Outbound::Block)
        .outbound("direct", Outbound::direct())
        .routing(Routing {
            rules,
            default: "choice".into(),
            ..Default::default()
        })
        .build()
        .unwrap()
}

async fn echo() -> SocketAddr {
    let s = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let a = s.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut c, _)) = s.accept().await {
            tokio::spawn(async move {
                let (mut r, mut w) = c.split();
                let _ = tokio::io::copy(&mut r, &mut w).await;
            });
        }
    });
    a
}
async fn connect(proxy: SocketAddr, dst: SocketAddr) -> io::Result<TcpStream> {
    let mut c = TcpStream::connect(proxy).await?;
    c.write_all(&[5, 1, 0]).await?;
    let mut method = [0; 2];
    c.read_exact(&mut method).await?;
    assert_eq!(method, [5, 0]);
    let mut req = vec![5, 1, 0, 1, 127, 0, 0, 1];
    req.extend(dst.port().to_be_bytes());
    c.write_all(&req).await?;
    let mut status = [0; 10];
    c.read_exact(&mut status).await?;
    if status[1] != 0 {
        return Err(io::Error::other("rejected"));
    }
    Ok(c)
}
async fn roundtrip(c: &mut TcpStream) {
    c.write_all(b"hello").await.unwrap();
    let mut reply = [0; 5];
    c.read_exact(&mut reply).await.unwrap();
    assert_eq!(&reply, b"hello");
}

#[tokio::test]
async fn control_preserves_normal_connections_named_like_the_dns_action() {
    let cfg = Config::builder()
        .inbound("test", Inbound::socks(local()))
        .outbound("hijack-dns", Outbound::direct())
        .build()
        .unwrap();
    timeout(Duration::from_secs(5), async {
        let engine = Engine::start(cfg.clone()).await.unwrap();
        let mut client = connect(engine.listeners()[0].1, echo().await)
            .await
            .unwrap();
        roundtrip(&mut client).await;
        engine.set_mode(Mode::Direct);
        roundtrip(&mut client).await;
        assert_eq!(engine.apply(cfg).await.unwrap(), Apply::Applied(2));
        roundtrip(&mut client).await;
        engine.shutdown().await;
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn socks_udp_forwards_a_ready_burst_on_a_single_worker() -> io::Result<()> {
    let engine = Engine::start(cfg(false, false)).await?;
    let mut control = TcpStream::connect(engine.listeners()[0].1).await?;
    control
        .write_all(&[5, 1, 0, 5, 3, 0, 1, 0, 0, 0, 0, 0, 0])
        .await?;
    let mut answer = [0; 12];
    control.read_exact(&mut answer).await?;
    assert_eq!(&answer[..10], &[5, 0, 5, 0, 0, 1, 127, 0, 0, 1]);
    let port = u16::from_be_bytes([answer[10], answer[11]]);
    let origin = UdpSocket::bind("127.0.0.1:0").await?;
    let socket = UdpSocket::bind("127.0.0.1:0").await?;
    socket.connect(("127.0.0.1", port)).await?;
    let mut header = vec![0, 0, 0, 1, 127, 0, 0, 1];
    header.extend_from_slice(&origin.local_addr()?.port().to_be_bytes());
    // Queue the complete burst before giving the relay a turn.
    let mut buf = [0; 1500];
    for (count, size) in [(16, 1152), (48, 160), (1, 0)] {
        for id in 0..count {
            let mut datagram = header.clone();
            datagram.resize(header.len() + size, id);
            socket.send(&datagram).await?;
        }
        for id in 0..count {
            let (n, src) = timeout(Duration::from_secs(2), origin.recv_from(&mut buf))
                .await
                .unwrap_or_else(|_| {
                    panic!("only {id}/{count} datagrams of {size} bytes arrived")
                })?;
            assert_eq!(&buf[..n], vec![id; size]);
            origin.send_to(&buf[..n], src).await?;
        }
        for id in 0..count {
            let n = timeout(Duration::from_secs(2), socket.recv(&mut buf)).await??;
            assert_eq!(&buf[..header.len()], header);
            assert_eq!(&buf[header.len()..n], vec![id; size]);
        }
    }
    engine.shutdown().await;
    Ok(())
}
#[tokio::test]
async fn reload_selector_preserve_interrupt_and_stale_revisions() {
    timeout(Duration::from_secs(8), async {
        let echo = echo().await;
        let engine = Engine::start(cfg(false, false)).await.unwrap();
        let proxy = engine.listeners()[0].1;
        let mut old = connect(proxy, echo).await.unwrap();
        roundtrip(&mut old).await;
        assert_eq!(engine.transferred_bytes(), (5, 5));
        assert_eq!(engine.connections()[0].received_bytes, 5);
        engine.select("choice", "deny").unwrap();
        assert!(connect(proxy, echo).await.is_err());
        roundtrip(&mut old).await;
        engine
            .probe("direct", "127.0.0.1", echo.port(), b"probe", b"probe")
            .await
            .unwrap();
        assert!(connect(proxy, echo).await.is_err());
        assert_eq!(
            engine
                .apply_revision(cfg(true, true), Some(1))
                .await
                .unwrap(),
            Apply::Applied(2)
        );
        assert!(
            engine
                .apply_revision(cfg(true, false), Some(1))
                .await
                .is_err()
        );
        assert_eq!(
            engine
                .apply(Config::builder().build().unwrap())
                .await
                .unwrap(),
            Apply::RestartRequired
        );
        assert_eq!(engine.status().revision, 2);
        roundtrip(&mut old).await;
        engine.select("choice", "direct").unwrap();
        let mut b = [0];
        assert_eq!(old.read(&mut b).await.unwrap(), 0);
        assert!(connect(proxy, echo).await.is_err());
        engine.set_mode(Mode::Direct);
        let mut new = connect(proxy, echo).await.unwrap();
        roundtrip(&mut new).await;
        new.shutdown().await.unwrap();
        assert_eq!(new.read(&mut b).await.unwrap(), 0);
        engine.shutdown().await;
        TcpListener::bind(proxy).await.unwrap();
    })
    .await
    .unwrap()
}
#[test]
fn invalid_config_paths_and_redaction() {
    let member = |tag: &str| {
        Outbound::Selector(Selector {
            members: vec![tag.into()],
            ..Default::default()
        })
    };
    for (builder, path) in [
        (
            Config::builder().outbound("s", member("s")),
            "$/outbounds/0/outbounds",
        ),
        (
            Config::builder().outbound("s", member("missing")),
            "$/outbounds/0/outbounds/0",
        ),
        (
            Config::builder()
                .inbound("x", Inbound::mixed(local()))
                .inbound("x", Inbound::socks(local())),
            "$/inbounds/1/tag",
        ),
        (
            Config::builder()
                .inbound("a", Inbound::http(([127, 0, 0, 1], 80)))
                .inbound("b", Inbound::mixed(([0, 0, 0, 0], 80))),
            "$/inbounds/1/listen_port",
        ),
        (
            Config::builder().routing(Routing {
                default: "never-print".into(),
                ..Default::default()
            }),
            "$/route/final",
        ),
        (
            Config::builder().dns(Dns::default().server(
                "",
                DnsServer::Udp(DnsEndpoint {
                    endpoint: Endpoint::new("127.0.0.1", 0),
                    detour: Some("unknown".into()),
                    resolver: None,
                }),
            )),
            "$/dns/servers/0/detour",
        ),
    ] {
        let e = builder.build().err().unwrap();
        assert_eq!(e.path, path, "{e}");
        assert!(!e.to_string().contains("never-print"));
    }
    Config::builder()
        .inbound("a", Inbound::mixed(local()))
        .outbound("a", Outbound::direct())
        .build()
        .unwrap();
}

#[tokio::test]
async fn failed_start_releases_earlier_listeners() {
    let busy = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let free = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = free.local_addr().unwrap();
    drop(free);
    let cfg = Config::builder()
        .inbound("free", Inbound::mixed(addr))
        .inbound("busy", Inbound::mixed(busy.local_addr().unwrap()))
        .build()
        .unwrap();
    assert!(Engine::start(cfg).await.is_err());
    TcpListener::bind(addr).await.unwrap();
}
#[tokio::test]
async fn urltest_retries_a_probe_invalidated_mid_request() -> io::Result<()> {
    let web = TcpListener::bind("127.0.0.1:0").await?;
    let cfg = Config::builder()
        .outbound(
            "auto",
            Outbound::UrlTest(UrlTest {
                members: vec!["direct".into()],
                url: format!("http://{}/health", web.local_addr()?),
                interval: Duration::from_secs(60),
                ..Default::default()
            }),
        )
        .outbound("direct", Outbound::direct())
        .build()
        .unwrap();
    let engine = Engine::start(cfg).await?;
    let (mut first, _) = timeout(Duration::from_secs(2), web.accept()).await??;
    let mut buf = [0; 512];
    assert!(first.read(&mut buf).await? > 0);
    engine.set_mode(Mode::Direct);
    drop(first);
    // The first result belongs to the old network context. Don't let this
    // group sleep until the next interval with no usable measurements.
    let (mut retry, _) = timeout(Duration::from_secs(2), web.accept()).await??;
    assert!(retry.read(&mut buf).await? > 0);
    retry
        .write_all(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n")
        .await?;
    timeout(Duration::from_secs(2), async {
        while !engine.probe_delays("auto").unwrap().contains_key("direct") {
            tokio::task::yield_now().await;
        }
    })
    .await?;
    engine.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn urltest_uses_measured_member_and_forwards_payload() {
    timeout(Duration::from_secs(8), async {
        let web = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let http_port = web.local_addr().unwrap().port();
        tokio::spawn(async move {
            loop {
                let (mut c, _) = web.accept().await.unwrap();
                tokio::spawn(async move {
                    let mut b = [0; 512];
                    let n = c.read(&mut b).await.unwrap();
                    assert!(b[..n].starts_with(b"HEAD /health "));
                    c.write_all(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n")
                        .await
                        .unwrap();
                });
            }
        });
        let busy = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let bad = busy.local_addr().unwrap().port();
        // Keep the address reserved and close every attempt without a SOCKS handshake.
        tokio::spawn(async move {
            loop {
                drop(busy.accept().await.unwrap());
            }
        });
        let cfg = Config::builder()
            .inbound("in", Inbound::socks(local()))
            .outbound(
                "auto",
                Outbound::UrlTest(UrlTest {
                    members: vec!["broken".into(), "good".into()],
                    url: format!("http://127.0.0.1:{http_port}/health"),
                    interval: Duration::from_secs(1),
                    ..Default::default()
                }),
            )
            .outbound("broken", Outbound::socks(Endpoint::new("127.0.0.1", bad)))
            .outbound("good", Outbound::direct())
            .build()
            .unwrap();
        let engine = Engine::start(cfg).await.unwrap();
        while !engine.probe_delays("auto").unwrap().contains_key("good") {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let address = echo().await;
        let mut c = connect(engine.listeners()[0].1, address).await.unwrap();
        roundtrip(&mut c).await;
        assert_eq!(engine.connections()[0].outbound, "good");
        engine.shutdown().await;
    })
    .await
    .unwrap()
}

#[tokio::test]
async fn direct_large_transfer_preserves_half_close_and_counts_payload() {
    timeout(Duration::from_secs(8), async {
        let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let destination = origin.local_addr().unwrap();
        let payload: Vec<u8> = (0..768 * 1024).map(|i| (i % 251) as u8).collect();
        let response = payload.iter().rev().copied().collect::<Vec<_>>();
        let expected = payload.clone();
        let reply = response.clone();
        let service = tokio::spawn(async move {
            let (mut peer, _) = origin.accept().await.unwrap();
            let mut received = Vec::new();
            peer.read_to_end(&mut received).await.unwrap();
            assert_eq!(received, expected);
            peer.write_all(&reply).await.unwrap();
            peer.shutdown().await.unwrap();
        });
        let engine = Engine::start(cfg(false, false)).await.unwrap();
        let mut client = connect(engine.listeners()[0].1, destination).await.unwrap();
        client.write_all(&payload).await.unwrap();
        client.shutdown().await.unwrap();
        let mut actual = Vec::new();
        client.read_to_end(&mut actual).await.unwrap();
        assert_eq!(actual, response);
        service.await.unwrap();
        assert_eq!(
            engine.transferred_bytes(),
            (payload.len() as u64, response.len() as u64)
        );
        engine.shutdown().await;
    })
    .await
    .unwrap();
}

#[cfg(all(target_os = "linux", feature = "hysteria2-inbound"))]
#[tokio::test]
async fn hysteria2_download_preserves_sniffed_bytes_half_close_and_counts() {
    async fn transfer(from: &mut TcpStream, to: &mut TcpStream, data: &[u8], already_sent: usize) {
        let mut received = Vec::new();
        let send = async {
            from.write_all(&data[already_sent..]).await.unwrap();
            from.shutdown().await.unwrap();
        };
        let ((), count) = tokio::join!(send, to.read_to_end(&mut received));
        assert_eq!(count.unwrap(), data.len());
        assert!(received == data);
    }

    let key = rcgen::KeyPair::generate().unwrap();
    let mut params = rcgen::CertificateParams::new(vec!["localhost".into()]).unwrap();
    let now = rcgen::date_time_ymd(1970, 1, 1) + std::time::UNIX_EPOCH.elapsed().unwrap();
    params.not_before = now - Duration::from_secs(60);
    params.not_after = now + Duration::from_secs(600);
    let cert = params.self_signed(&key).unwrap().pem();
    let password = getrandom::u64().unwrap().to_string();
    timeout(Duration::from_secs(15), async {
        let server_config = Config::builder()
            .optimisation(Optimisation::Server)
            .inbound(
                "wire",
                Inbound::Hysteria2(Hysteria2Server {
                    listen: local(),
                    passwords: vec![password.clone()],
                    certificate: Pem::Inline(cert.clone()),
                    key: Pem::Inline(key.serialize_pem()),
                    options: Default::default(),
                }),
            )
            .build()
            .unwrap();
        let server = Engine::start(server_config).await.unwrap();
        let mut hy = Hysteria2Client::new(server.listeners()[0].1, password);
        hy.tls = ClientTls {
            server_name: "localhost".into(),
            certificate: Some(Pem::Inline(cert)),
        };
        let rules = vec![
            Rule::new(
                Traffic {
                    inbounds: vec!["plain".into()],
                    ..Default::default()
                },
                Action::Route("hy".into()),
            ),
            Rule::new(
                Traffic::default(),
                Action::Sniff {
                    protocols: vec![Protocol::Http],
                    timeout: Duration::ZERO,
                },
            ),
            Rule::new(
                Traffic {
                    protocols: vec![Protocol::Http],
                    ..Default::default()
                },
                Action::Route("hy".into()),
            ),
        ];
        let client_config = Config::builder()
            .inbound("plain", Inbound::socks(local()))
            .inbound("inspect", Inbound::socks(local()))
            .outbound("hy", Outbound::Hysteria2(hy))
            .outbound("deny", Outbound::Block)
            .routing(Routing {
                rules,
                default: "deny".into(),
                ..Default::default()
            })
            .build()
            .unwrap();
        let client = Engine::start(client_config).await.unwrap();

        let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let header = b"POST / HTTP/1.1\r\nHost: localhost\r\nContent-Length: 65537\r\n\r\n";
        let mut request = header.to_vec();
        request.resize(header.len() + 65537, 0);
        getrandom::fill(&mut request[header.len()..]).unwrap();
        let mut reply = vec![0; 1024 * 1024 + 17];
        getrandom::fill(&mut reply).unwrap();
        let mut totals = (0, 0);
        for (tag, proxy) in client.listeners() {
            let mut socket = connect(*proxy, origin.local_addr().unwrap()).await.unwrap();
            socket.write_all(header).await.unwrap();
            let (mut peer, _) = origin.accept().await.unwrap();
            // Reverse the FIN order on the sniffed path. The sender of the
            // first FIN must still receive the complete opposite direction.
            if tag == "plain" {
                transfer(&mut socket, &mut peer, &request, header.len()).await;
                transfer(&mut peer, &mut socket, &reply, 0).await;
            } else {
                transfer(&mut peer, &mut socket, &reply, 0).await;
                transfer(&mut socket, &mut peer, &request, header.len()).await;
            }
            totals.0 += request.len() as u64;
            totals.1 += reply.len() as u64;
            assert_eq!(client.transferred_bytes(), totals);
            assert_eq!(server.transferred_bytes(), totals);
        }
        client.shutdown().await;
        server.shutdown().await;
    })
    .await
    .unwrap();
}

#[cfg(unix)]
#[test]
fn check_rejects_special_and_oversized_dns_ca_files() {
    use std::{ffi::CString, os::unix::ffi::OsStrExt};
    let dir = tempfile::tempdir().unwrap();
    let fifo = dir.path().join("ca.pem");
    let path = CString::new(fifo.as_os_str().as_bytes()).unwrap();
    // mkfifo reads a valid, NUL-terminated path only during this call.
    assert_eq!(unsafe { libc::mkfifo(path.as_ptr(), 0o600) }, 0);
    let cfg = Config::builder().dns(Dns::default().server(
        "secure",
        DnsServer::Tls(
            DnsEndpoint::new(Endpoint::new("127.0.0.1", 0)),
            ClientTls {
                certificate: Some(Pem::File("ca.pem".into())),
                ..Default::default()
            },
        ),
    ));
    assert_eq!(
        cfg.clone().build_at(dir.path()).err().unwrap().path,
        "$/dns/servers/0/tls/certificate_path"
    );
    std::fs::remove_file(&fifo).unwrap();
    let file = std::fs::File::create(fifo).unwrap();
    file.set_len(1_048_577).unwrap();
    assert_eq!(
        cfg.clone().build_at(dir.path()).err().unwrap().path,
        "$/dns/servers/0/tls/certificate_path"
    );
}

#[cfg(feature = "vless-inbound")]
#[tokio::test]
async fn atomic_controls_and_traffic_after_close() {
    use hopium_core::{Control, RouteTraffic};

    timeout(Duration::from_secs(8), async {
        let id = hopium_core::vless::parse_uuid("11111111-2222-4333-8444-555555555555").unwrap();
        let server_config = Config::builder()
            .inbound(
                "wire",
                Inbound::Vless(VlessServer {
                    listen: local(),
                    users: vec![id],
                    reality: None,
                }),
            )
            .build()
            .unwrap();
        let server = Engine::start(server_config).await.unwrap();
        let (tag, addr) = &server.listeners()[0];
        assert_eq!(tag, "wire");
        let desktop = Config::builder()
            .inbound("local", Inbound::socks(local()))
            .outbound("direct", Outbound::direct())
            .outbound(
                "remote",
                Outbound::Vless(VlessClient {
                    endpoint: (*addr).into(),
                    user: id,
                    network: Some(Network::Tcp),
                    reality: None,
                    dial: Default::default(),
                }),
            )
            .outbound(
                "auto",
                Outbound::UrlTest(UrlTest {
                    members: vec!["remote".into()],
                    url: "http://127.0.0.1:1".into(),
                    ..Default::default()
                }),
            )
            .outbound(
                "vpn",
                Outbound::Selector(Selector {
                    members: vec!["direct".into(), "auto".into()],
                    interrupt_existing: true,
                    ..Default::default()
                }),
            )
            .routing(Routing {
                rules: vec![direct_rule()],
                default: "vpn".into(),
                ..Default::default()
            })
            .build()
            .unwrap();
        let control = |mode, member: &str| Control {
            mode: Some(mode),
            selectors: [("vpn".into(), member.into())].into(),
            ..Default::default()
        };
        let core = Engine::start_controlled(desktop.clone(), control(Mode::Direct, "direct"))
            .await
            .unwrap();
        let proxy = core.listeners()[0].1;
        let target = echo().await;
        assert_eq!(core.status().mode, Mode::Direct);
        let mut direct = connect(proxy, target).await.unwrap();
        roundtrip(&mut direct).await;

        assert!(
            core.apply_controlled(desktop.clone(), Some(1), control(Mode::Rule, "missing"))
                .await
                .is_err()
        );
        assert_eq!(core.status().mode, Mode::Direct);
        assert_eq!(core.status().revision, 1);
        assert_eq!(
            core.apply_controlled(desktop.clone(), Some(1), control(Mode::Rule, "auto"))
                .await
                .unwrap(),
            Apply::Applied(2)
        );
        assert_eq!(core.status().mode, Mode::Rule);
        let groups = core.groups();
        assert_eq!(
            groups
                .iter()
                .find(|g| g.tag == "vpn")
                .unwrap()
                .selected
                .as_deref(),
            Some("auto")
        );
        assert_eq!(
            groups
                .iter()
                .find(|g| g.tag == "auto")
                .unwrap()
                .selected
                .as_deref(),
            Some("remote")
        );
        let mut relayed = connect(proxy, target).await.unwrap();
        roundtrip(&mut relayed).await;
        let mut status = core.subscribe();
        drop(direct);
        drop(relayed);
        status.wait_for(|s| s.connections == 0).await.unwrap();
        assert_eq!(
            core.route_traffic(),
            RouteTraffic {
                direct_upload: 5,
                direct_download: 5,
                proxy_upload: 5,
                proxy_download: 5,
            }
        );
        assert_eq!(core.transferred_bytes(), (10, 10));
        core.shutdown().await;
        server.shutdown().await;
    })
    .await
    .unwrap();
}

#[cfg(target_os = "linux")]
mod plain_vless {
    use super::*;
    use hopium_core::vless;

    const DESTINATION: SocketAddr =
        SocketAddr::new(std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST), 19080);

    struct Fixture {
        engine: Engine,
        peer: TcpListener,
        user: [u8; 16],
    }

    impl Fixture {
        async fn new() -> Self {
            let peer = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let mut random = [0; 16];
            getrandom::fill(&mut random).unwrap();
            let id = uuid::Builder::from_random_bytes(random).into_uuid();
            let config = Config::builder()
                .inbound("local", Inbound::socks(local()))
                .outbound(
                    "plain",
                    Outbound::Vless(VlessClient {
                        endpoint: peer.local_addr().unwrap().into(),
                        user: *id.as_bytes(),
                        network: Some(Network::Tcp),
                        reality: None,
                        dial: Default::default(),
                    }),
                )
                .build()
                .unwrap();
            let engine = Engine::start(config).await.unwrap();
            Self {
                engine,
                peer,
                user: *id.as_bytes(),
            }
        }

        async fn pair(&self) -> (TcpStream, TcpStream) {
            let client = connect(self.engine.listeners()[0].1, DESTINATION)
                .await
                .unwrap();
            let (mut wire, _) = self.peer.accept().await.unwrap();
            let request = vless::accept(&mut wire, &[self.user]).await.unwrap();
            assert_eq!(request.command, vless::Command::Tcp);
            assert_eq!(request.port, DESTINATION.port());
            (client, wire)
        }
    }

    #[tokio::test]
    async fn upload_and_fin_can_precede_the_fragmented_response() {
        timeout(Duration::from_secs(12), async {
            let fixture = Fixture::new().await;
            let (mut client, mut wire) = fixture.pair().await;
            let upload: Vec<_> = (0..1_048_607).map(|i| (i % 251) as u8).collect();
            let download: Vec<_> = (0..2_097_173).map(|i| (i % 239) as u8).collect();
            let sender = async {
                client.write_all(&upload).await.unwrap();
                client.shutdown().await.unwrap();
                let mut reply = Vec::new();
                client.read_to_end(&mut reply).await.unwrap();
                assert!(reply == download);
            };
            let receiver = async {
                let mut data = Vec::new();
                wire.read_to_end(&mut data).await.unwrap();
                assert!(data == upload);
                wire.write_all(&[0]).await.unwrap();
                tokio::task::yield_now().await;
                // The length and the start of the payload arrive together.
                wire.write_all(&[0, download[0], download[1]])
                    .await
                    .unwrap();
                wire.write_all(&download[2..]).await.unwrap();
                wire.shutdown().await.unwrap();
            };
            tokio::join!(sender, receiver);
            assert_eq!(
                fixture.engine.transferred_bytes(),
                (upload.len() as u64, download.len() as u64)
            );
            fixture.engine.shutdown().await;
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn invalid_or_truncated_response_cannot_forward_a_prefix_or_payload() {
        timeout(Duration::from_secs(8), async {
            let fixture = Fixture::new().await;
            for response in [&b"\x01\x00payload"[..], b"\x00\x01xpayload", b"\x00", b""] {
                let (mut client, mut wire) = fixture.pair().await;
                wire.write_all(response).await.unwrap();
                wire.shutdown().await.unwrap();
                let mut buffer = Vec::new();
                match client.read_to_end(&mut buffer).await {
                    Ok(n) => assert_eq!(n, 0),
                    Err(e) => assert_eq!(e.kind(), io::ErrorKind::ConnectionReset),
                }
                assert!(buffer.is_empty());
            }
            assert_eq!(fixture.engine.transferred_bytes(), (0, 0));
            fixture.engine.shutdown().await;
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn reverse_half_close_and_pipe_limit_keep_the_same_framing() {
        timeout(Duration::from_secs(12), async {
            let fixture = Fixture::new().await;
            // Keep more than the shared 32 relay permits live at once.
            let mut peers = Vec::new();
            for _ in 0..35 {
                let (mut client, mut wire) = fixture.pair().await;
                wire.write_all(b"\0\0hello").await.unwrap();
                wire.shutdown().await.unwrap();
                let mut reply = Vec::new();
                client.read_to_end(&mut reply).await.unwrap();
                assert_eq!(reply, b"hello");
                peers.push((client, wire));
            }
            for (mut client, mut wire) in peers {
                client.write_all(b"bye").await.unwrap();
                client.shutdown().await.unwrap();
                let mut data = Vec::new();
                wire.read_to_end(&mut data).await.unwrap();
                assert_eq!(data, b"bye");
            }
            assert_eq!(fixture.engine.transferred_bytes(), (35 * 3, 35 * 5));
            fixture.engine.shutdown().await;
        })
        .await
        .unwrap();
    }
}
