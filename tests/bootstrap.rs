use hickory_proto::{
    op::{Message, MessageType},
    rr::{RData, Record, rdata::A},
};
use hopium_core::options::*;
use hopium_core::{Config, Engine, Mode};
use std::{
    net::{IpAddr, Ipv4Addr},
    sync::{
        Arc,
        atomic::{AtomicU8, Ordering},
    },
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, UdpSocket},
    time::timeout,
};

#[tokio::test]
async fn urltest_tries_the_next_address_from_its_selected_resolver() {
    let socks = Engine::start(
        Config::builder()
            .inbound("in", Inbound::socks(([127, 0, 0, 1], 0)))
            .build()
            .unwrap(),
    )
    .await
    .unwrap();
    for leaf in [Outbound::direct(), Outbound::socks(socks.listeners()[0].1)] {
        let web = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = web.local_addr().unwrap().port();
        let dns = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let group = UrlTest {
            members: vec!["leaf".into()],
            url: format!("http://multi.test:{port}/health"),
            resolvers: [(
                "leaf".into(),
                Resolver {
                    server: "test".into(),
                    strategy: Strategy::Ipv4Only,
                },
            )]
            .into(),
            ..Default::default()
        };
        let cfg = Config::builder()
            .dns(Dns::default().server(
                "test",
                DnsServer::Udp(DnsEndpoint::new(dns.local_addr().unwrap())),
            ))
            .outbound("auto", Outbound::UrlTest(group))
            .outbound("leaf", leaf)
            .build()
            .unwrap();
        let engine = Engine::start(cfg).await.unwrap();
        timeout(Duration::from_secs(8), async {
            let mut buf = [0; 1024];
            let (n, src) = dns.recv_from(&mut buf).await.unwrap();
            let mut answer = Message::from_vec(&buf[..n]).unwrap();
            let name = answer.query().unwrap().name().clone();
            assert_eq!(name.to_ascii(), "multi.test.");
            answer.set_message_type(MessageType::Response);
            for last in [2, 1] {
                answer.add_answer(Record::from_rdata(
                    name.clone(),
                    60,
                    RData::A(A(Ipv4Addr::new(127, 0, 0, last))),
                ));
            }
            dns.send_to(&answer.to_vec().unwrap(), src).await.unwrap();
            let (mut client, _) = web.accept().await.unwrap();
            let mut request = Vec::new();
            while !request.ends_with(b"\r\n\r\n") {
                assert!(request.len() < 2048);
                request.push(client.read_u8().await.unwrap());
            }
            let request = String::from_utf8(request).unwrap().to_ascii_lowercase();
            assert!(request.starts_with("head /health "));
            assert!(request.contains(&format!("host: multi.test:{port}\r\n")));
            client
                .write_all(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n")
                .await
                .unwrap();
            while !engine.probe_delays("auto").unwrap().contains_key("leaf") {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("second DNS address never received a successful probe");
        engine.shutdown().await;
    }
    socks.shutdown().await;
}

#[tokio::test]
async fn named_peer_and_dns_use_the_selected_bootstrap_and_refresh_expired_answers() {
    let bootstrap = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let transport = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let rp = bootstrap.local_addr().unwrap().port();
    let tp = transport.local_addr().unwrap().port();
    let last = Arc::new(AtomicU8::new(1));
    for (sock, base) in [(bootstrap, true), (transport, false)] {
        let last = last.clone();
        tokio::spawn(async move {
            let mut buf = [0; 512];
            loop {
                let (n, peer) = sock.recv_from(&mut buf).await.unwrap();
                let mut m = Message::from_vec(&buf[..n]).unwrap();
                let q = m.query().unwrap().name().clone();
                let ip = if base {
                    Ipv4Addr::LOCALHOST
                } else {
                    Ipv4Addr::new(192, 0, 2, last.load(Ordering::Acquire))
                };
                m.set_message_type(MessageType::Response)
                    .add_answer(Record::from_rdata(q, 1, RData::A(A(ip))));
                sock.send_to(&m.to_vec().unwrap(), peer).await.unwrap();
            }
        });
    }
    let peer = Engine::start(
        Config::builder()
            .inbound("in", Inbound::socks(([127, 0, 0, 1], 0)))
            .build()
            .unwrap(),
    )
    .await
    .unwrap();
    let dns = Dns {
        default: "data".into(),
        direct_mode_server: "boot".into(),
        strategy: Strategy::Ipv4Only,
        optimistic: Some(Duration::from_secs(30)),
        ..Default::default()
    }
    .server(
        "boot",
        DnsServer::Udp(DnsEndpoint::new(Endpoint::new("127.0.0.1", rp))),
    )
    .server(
        "data",
        DnsServer::Udp(DnsEndpoint {
            endpoint: Endpoint::new("resolver.example.invalid", tp),
            resolver: Some(Resolver::new("boot")),
            detour: None,
        }),
    );
    let named = Outbound::Socks(SocksClient {
        endpoint: Endpoint::new("peer.example.invalid", peer.listeners()[0].1.port()),
        credentials: None,
        dial: DialOptions {
            resolver: Some(Resolver {
                server: "boot".into(),
                strategy: Strategy::Ipv4Only,
            }),
            ..Default::default()
        },
    });
    let engine = Engine::start(
        Config::builder()
            .dns(dns)
            .outbound("named", named)
            .build()
            .unwrap(),
    )
    .await
    .unwrap();
    let echo = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = echo.local_addr().unwrap().port();
    tokio::spawn(async move {
        let (mut s, _) = echo.accept().await.unwrap();
        let (mut r, mut w) = s.split();
        tokio::io::copy(&mut r, &mut w).await.unwrap();
    });
    engine
        .probe("named", "127.0.0.1", port, b"named", b"named")
        .await
        .unwrap();
    let lookup = || engine.lookup("cache.example.invalid", Some("data"));
    assert_eq!(lookup().await.unwrap(), vec![IpAddr::from([192, 0, 2, 1])]);
    tokio::time::sleep(Duration::from_millis(1150)).await;
    last.store(2, Ordering::Release);
    assert_eq!(lookup().await.unwrap(), vec![IpAddr::from([192, 0, 2, 1])]);
    timeout(Duration::from_secs(3), async {
        while lookup().await.unwrap() != vec![IpAddr::from([192, 0, 2, 2])] {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
    engine.set_mode(Mode::Direct);
    assert_eq!(
        lookup().await.unwrap(),
        vec![IpAddr::from(Ipv4Addr::LOCALHOST)]
    );
    engine.shutdown().await;
    peer.shutdown().await;
}
#[test]
fn selector_chains_and_cycles_are_checked_with_and_without_dns() {
    let selector = |members| {
        Outbound::Selector(Selector {
            members,
            ..Default::default()
        })
    };
    let mut config = Config::builder();
    for i in 0..1023 {
        config = config.outbound("", selector(vec![(i + 1).to_string()]));
    }
    config = config.outbound("", Outbound::direct());
    for with_dns in [false, true] {
        if with_dns {
            config = config.dns(Dns::default().server("local", DnsServer::Local));
        }
        config.outbounds[1022].1 = selector(vec!["1023".into()]);
        config.clone().build().unwrap();
        config.outbounds[1022].1 = selector(vec!["1023".into(), "0".into()]);
        let err = config.clone().build().err().unwrap();
        assert_eq!(err.path, "$/outbounds/0/outbounds");
    }
}

#[test]
fn direct_mode_override_can_close_an_otherwise_acyclic_bootstrap_path() {
    let mut dns = Dns::default().server("bootstrap", DnsServer::Local).server(
        "named",
        DnsServer::Udp(DnsEndpoint {
            endpoint: Endpoint::new("resolver.test", 0),
            resolver: Some(Resolver::new("bootstrap")),
            detour: None,
        }),
    );
    Config::builder().dns(dns.clone()).build().unwrap();
    dns.direct_mode_server = "named".into();
    let err = Config::builder().dns(dns).build().err().unwrap();
    assert_eq!(err.path, "$/dns/servers/1");
    assert!(err.message.contains("cycle"));
}

#[test]
fn dns_transport_and_outbound_cycles_are_rejected_before_io() {
    let dns = Dns::default().server(
        "resolver",
        DnsServer::Udp(DnsEndpoint {
            endpoint: Endpoint::new("127.0.0.1", 0),
            detour: Some("pool".into()),
            resolver: None,
        }),
    );
    let config = Config::builder()
        .dns(dns)
        .outbound(
            "pool",
            Outbound::Selector(Selector {
                members: vec!["direct".into(), "recursive".into()],
                ..Default::default()
            }),
        )
        .outbound("direct", Outbound::direct())
        .outbound(
            "recursive",
            Outbound::Socks(SocksClient {
                endpoint: Endpoint::new("loop.test", 1080),
                credentials: None,
                dial: DialOptions {
                    resolver: Some(Resolver::new("resolver")),
                    ..Default::default()
                },
            }),
        );
    let error = config.build().err().unwrap().to_string();
    assert!(error.contains("cycle") && error.contains("$/"));
    let bad = Dns {
        disable_cache: true,
        optimistic: Some(Duration::ZERO),
        ..Default::default()
    }
    .server(
        "test",
        DnsServer::Udp(DnsEndpoint::new(Endpoint::new("127.0.0.1", 0))),
    );
    assert!(Config::builder().dns(bad).build().is_err());
}
