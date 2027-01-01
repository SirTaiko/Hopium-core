use super::*;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

#[tokio::test]
async fn silent_first_socks_destination_does_not_consume_the_whole_dial_timeout() -> io::Result<()>
{
    async fn request(listener: &TcpListener, last: u8) -> io::Result<TcpStream> {
        let (mut stream, _) = listener.accept().await?;
        let mut greeting = [0; 3];
        stream.read_exact(&mut greeting).await?;
        assert_eq!(greeting, [5, 1, 0]);
        stream.write_all(&[5, 0]).await?;
        let mut request = [0; 10];
        stream.read_exact(&mut request).await?;
        assert_eq!(request, [5, 1, 0, 1, 192, 0, 2, last, 0, 80]);
        Ok(stream)
    }

    let proxy = TcpListener::bind("127.0.0.1:0").await?;
    let cfg = Config::builder()
        .outbound("relay", crate::Outbound::socks(proxy.local_addr()?))
        .build()
        .unwrap();
    let engine = Engine::start(cfg).await?;
    let target = Target::new("multi.test", 80)?;
    let mut flow = engine
        .shared
        .flow("in", &target, "tcp", Some("relay"))
        .await?;
    flow.addresses = vec!["192.0.2.1".parse().unwrap(), "192.0.2.2".parse().unwrap()];
    let serve = async {
        let mut first = request(&proxy, 1).await?;
        tokio::time::pause();
        tokio::time::advance(DEADLINE / 2 + Duration::from_millis(100)).await;
        tokio::time::resume();
        assert_eq!(first.read(&mut [0]).await?, 0);
        let mut second = request(&proxy, 2).await?;
        second.write_all(&[5, 0, 0, 1, 127, 0, 0, 1, 0, 0]).await?;
        let mut payload = Vec::new();
        second.read_to_end(&mut payload).await?;
        assert_eq!(payload, b"once");
        Ok::<_, io::Error>(())
    };
    let dial = async {
        let mut stream = flow.open_tcp().await?;
        stream.write_all(b"once").await?;
        stream.shutdown().await
    };
    timeout(Duration::from_secs(8), async {
        tokio::try_join!(serve, dial)
    })
    .await??;
    drop(flow);
    engine.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn idle_listeners_leave_all_slots_available() -> io::Result<()> {
    let cfg = Config::builder()
        .inbound("socks", crate::Inbound::socks(([127, 0, 0, 1], 0)))
        .inbound("mixed", crate::Inbound::mixed(([127, 0, 0, 1], 0)))
        .build()
        .unwrap();
    let engine = Engine::start(cfg).await?;
    // Let both accept loops park, then use a slot without opening any sockets.
    tokio::task::yield_now().await;
    let slots: Vec<_> = std::iter::from_fn(|| engine.shared.try_slot()).collect();
    assert_eq!(slots.len(), Optimisation::Client.connection_slots());
    // A listener waiting for admission must still shut down promptly.
    let _queued = TcpStream::connect(engine.listeners()[1].1).await?;
    tokio::task::yield_now().await;
    timeout(Duration::from_secs(2), engine.shutdown()).await?;
    Ok(())
}

#[tokio::test]
async fn http_connect_holds_the_slot_until_the_tunnel_closes() -> io::Result<()> {
    let cfg = Config::builder()
        .inbound("mixed", crate::Inbound::mixed(([127, 0, 0, 1], 0)))
        .build()
        .unwrap();
    let engine = Engine::start(cfg).await?;
    let slots: Vec<_> = (1..Optimisation::Client.connection_slots())
        .map(|_| engine.shared.try_slot().unwrap())
        .collect();
    let origin = TcpListener::bind("127.0.0.1:0").await?;
    let proxy = engine.listeners()[0].1;
    timeout(Duration::from_secs(5), async {
        let mut tunnel = TcpStream::connect(proxy).await?;
        let address = origin.local_addr()?;
        let request = format!("CONNECT {address} HTTP/1.1\r\nHost: {address}\r\n\r\nping");
        tunnel.write_all(request.as_bytes()).await?;
        let (mut peer, _) = origin.accept().await?;
        let mut ping = [0; 4];
        peer.read_exact(&mut ping).await?;
        assert_eq!(&ping, b"ping");
        // A second request is queued until the CONNECT relay actually exits.
        let mut next = TcpStream::connect(proxy).await?;
        next.write_all(&[5, 1, 0]).await?;
        let mut method = [0; 2];
        assert!(
            timeout(Duration::from_millis(100), next.read_exact(&mut method))
                .await
                .is_err()
        );
        peer.write_all(b"pong").await?;
        peer.shutdown().await?;
        let mut response = Vec::new();
        tunnel.read_to_end(&mut response).await?;
        assert!(response.starts_with(b"HTTP/1.1 200 "));
        assert!(response.ends_with(b"\r\n\r\npong"));
        tunnel.shutdown().await?;
        next.read_exact(&mut method).await?;
        assert_eq!(method, [5, 0]);
        Ok::<_, io::Error>(())
    })
    .await??;
    drop(slots);
    engine.shutdown().await;
    Ok(())
}

#[cfg(feature = "hysteria2-inbound")]
#[test]
fn quic_peer_limit_validation_and_effective_limits() {
    use crate::options::{Hysteria2ListenerOptions, Hysteria2Server, Pem};
    let pair = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let config = |profile, quic_peer_limit| {
        Config::builder()
            .optimisation(profile)
            .inbound(
                "server",
                crate::Inbound::Hysteria2(Hysteria2Server {
                    listen: ([127, 0, 0, 1], 0).into(),
                    passwords: vec!["fixture".into()],
                    certificate: Pem::Inline(pair.cert.pem()),
                    key: Pem::Inline(pair.signing_key.serialize_pem()),
                    options: Hysteria2ListenerOptions {
                        quic_peer_limit,
                        ..Default::default()
                    },
                }),
            )
            .build()
    };
    for (profile, default, burst) in [
        (Optimisation::Client, 32, false),
        (Optimisation::Server, 1024, true),
    ] {
        for n in [
            None,
            Some(1),
            Some(1024),
            Some(1025),
            Some(2048),
            Some(10000),
            Some(65535),
        ] {
            let cfg = config(profile, n).unwrap();
            assert_eq!(
                PeerLimits::new(&cfg).at(0),
                hy::ServerLimits {
                    peers: usize::from(n.unwrap_or(default)),
                    udp_burst: burst
                }
            );
            if burst {
                assert_eq!(cfg.optimisation.connection_slots(), 2048);
                assert_eq!(cfg.optimisation.max_flows(), 4096);
            }
        }
    }
    assert_eq!(
        config(Optimisation::Client, Some(0)).err().unwrap().path,
        "$/inbounds/0/quic_peer_limit"
    );
}

#[cfg(any(target_os = "linux", windows))]
#[test]
fn outbound_pool_shares_the_upload_budget_without_changing_client_limits() {
    use crate::options::{Hysteria2Client, Outbound};
    let client = |mbps| {
        let mut c =
            Hysteria2Client::new(std::net::SocketAddr::from(([127, 0, 0, 1], 443)), "fixture");
        c.tls.server_name = "localhost".into();
        c.transport.up_mbps = mbps;
        Outbound::Hysteria2(c)
    };
    let single = |mbps| {
        Config::builder()
            .outbound("a", client(mbps))
            .build()
            .unwrap()
    };
    assert_eq!(
        Snapshot::share_upload_budget(&single(0)),
        cfg!(feature = "hysteria2-client-pool")
    );
    let server = Config::builder()
        .optimisation(Optimisation::Server)
        .outbound("a", client(0))
        .build()
        .unwrap()
        .with_hysteria2_tcp_pool("a", true)
        .unwrap();
    assert!(!Snapshot::share_upload_budget(&server));
    let strict = single(0).with_hysteria2_tcp_pool("a", false).unwrap();
    let opted = strict.clone().with_hysteria2_tcp_pool("a", true).unwrap();
    assert!(!Snapshot::share_upload_budget(&strict));
    assert!(Snapshot::share_upload_budget(&opted));
    assert_eq!(opted.optimisation, Optimisation::Client);
    assert_eq!(opted.optimisation.connection_slots(), 256);
    let limited = single(50).with_hysteria2_tcp_pool("a", true).unwrap();
    assert!(!Snapshot::share_upload_budget(&limited));
    let many = Config::builder()
        .outbound("a", client(0))
        .outbound("b", client(0))
        .build()
        .unwrap()
        .with_hysteria2_tcp_pool("a", false)
        .unwrap()
        .with_hysteria2_tcp_pool("b", false)
        .unwrap();
    assert!(Snapshot::share_upload_budget(&many));
}

#[cfg(target_os = "linux")]
#[test]
fn pooled_reads_require_a_local_client_group_without_a_bandwidth_limit() {
    use crate::options::{Hysteria2Client, Inbound, Outbound};
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

    let proxy = |ip| Inbound::socks(SocketAddr::new(ip, 0));
    let local = IpAddr::V4(Ipv4Addr::LOCALHOST);
    let loop6 = IpAddr::V6(Ipv6Addr::LOCALHOST);
    let wildcard = IpAddr::V4(Ipv4Addr::UNSPECIFIED);
    let other = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1));
    let build = |addresses: &[IpAddr], profile, policy, up, down, many| {
        let client = || {
            let mut c = Hysteria2Client::new(SocketAddr::new(local, 443), "fixture");
            c.tls.server_name = "localhost".into();
            c.transport.up_mbps = up;
            c.transport.down_mbps = down;
            Outbound::Hysteria2(c)
        };
        let mut builder = Config::builder().optimisation(profile);
        for (index, ip) in addresses.iter().enumerate() {
            builder = builder.inbound(format!("app{index}"), proxy(*ip));
        }
        builder = builder.outbound("hy", client());
        if many {
            builder = builder.outbound("second", client());
        }
        let cfg = builder
            .build()
            .unwrap()
            .with_hysteria2_tcp_pool("hy", policy)
            .unwrap();
        let eligible =
            Snapshot::use_pooled_loopback(&cfg.clone().with_hysteria2_pooled_loopback(true));
        assert_eq!(
            Snapshot::use_pooled_loopback(&cfg),
            cfg!(feature = "hysteria2-pooled-loopback") && eligible
        );
        let disabled = cfg
            .with_hysteria2_pooled_loopback(true)
            .with_hysteria2_pooled_loopback(false);
        assert!(!Snapshot::use_pooled_loopback(&disabled));
        eligible
    };
    let client = Optimisation::Client;
    assert!(build(&[local], client, true, 0, 0, false));
    assert!(build(&[local, loop6], client, true, 0, 0, false));
    assert!(!build(&[], client, true, 0, 0, false));
    assert!(!build(&[other], client, true, 0, 0, false));
    assert!(!build(&[local, wildcard], client, true, 0, 0, false));
    assert!(!build(&[local, other], client, true, 0, 0, false));
    assert!(!build(&[local], client, false, 0, 0, false));
    assert!(!build(&[local], client, true, 100, 0, false));
    assert!(!build(&[local], client, true, 0, 100, false));
    assert!(!build(&[local], client, true, 0, 0, true));
    assert!(!build(&[local], Optimisation::Server, true, 0, 0, false));
}

#[cfg(all(target_os = "linux", feature = "hysteria2-network-upload"))]
#[test]
fn network_uploads_require_known_proxy_listeners_and_unlimited_client_routes() {
    use crate::options::{Hysteria2Client, Inbound, Outbound};
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
    let local = IpAddr::V4(Ipv4Addr::LOCALHOST);
    let loop6 = IpAddr::V6(Ipv6Addr::LOCALHOST);
    let mapped = IpAddr::V6(Ipv4Addr::LOCALHOST.to_ipv6_mapped());
    let any = IpAddr::V4(Ipv4Addr::UNSPECIFIED);
    let peer = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1));
    let eligible = |addresses: &[IpAddr], profile, many, up, down| {
        let client = |a, b| {
            let mut c = Hysteria2Client::new(SocketAddr::new(local, 443), "fixture");
            c.tls.server_name = "localhost".into();
            c.transport.up_mbps = a;
            c.transport.down_mbps = b;
            Outbound::Hysteria2(c)
        };
        let mut builder = Config::builder()
            .optimisation(profile)
            .outbound("first", client(0, 0));
        for (i, ip) in addresses.iter().enumerate() {
            builder = builder.inbound(format!("app{i}"), Inbound::socks(SocketAddr::new(*ip, 0)));
        }
        if many {
            builder = builder.outbound("second", client(up, down));
        }
        Snapshot::network_sources(&builder.build().unwrap())
    };
    let client = Optimisation::Client;
    assert!(eligible(&[peer], client, true, 0, 0));
    assert!(!eligible(&[peer], client, false, 0, 0));
    assert!(!eligible(&[], client, true, 0, 0));
    for ip in [local, loop6, mapped, any, IpAddr::V6(Ipv6Addr::UNSPECIFIED)] {
        assert!(!eligible(&[peer, ip], client, true, 0, 0));
    }
    assert!(!eligible(&[peer], Optimisation::Server, true, 0, 0));
    assert!(!eligible(&[peer], client, true, 1, 0));
    assert!(!eligible(&[peer], client, true, 0, 1));
}

#[cfg(all(target_os = "linux", feature = "hysteria2-network-upload"))]
mod upload_routes {
    use super::*;
    use crate::options::{
        Action, Hysteria2Client, Outbound, Routing, Rule, Selector, Traffic, UrlTest,
    };
    use std::net::SocketAddr;

    fn transport() -> Outbound {
        let server = SocketAddr::from(([127, 0, 0, 1], 443));
        let mut c = Hysteria2Client::new(server, "fixture");
        c.tls.server_name = "localhost".into();
        Outbound::Hysteria2(c)
    }

    fn via(tag: &str, port: u16) -> Rule {
        Rule::new(
            Traffic {
                ports: vec![port],
                ..Default::default()
            },
            Action::Route(tag.into()),
        )
    }

    #[test]
    fn dormant_definitions_do_not_change_the_required_producer_count() {
        let mut builder = Config::builder().outbound("deny", Outbound::Block);
        let mut rules = Vec::new();
        for i in 0..100u16 {
            let tag = format!("path-{i}");
            builder = builder.outbound(&tag, transport());
            rules.push(via(&tag, 9000 + i));
        }
        rules.push(via("path-0", 11_000));
        let cfg = builder
            .outbound("spare", transport())
            .routing(Routing {
                rules,
                ..Default::default()
            })
            .build()
            .unwrap();
        assert_eq!(cfg.hy_clients.len(), 101);
        assert_eq!(Snapshot::network_routes(&cfg), 100);
        let mut next = cfg.clone();
        next.route.default = "spare".into();
        assert_eq!(Snapshot::network_routes(&next), 101);
        assert_eq!(Snapshot::network_routes(&cfg), 100);
    }

    #[test]
    fn selectable_fallbacks_count_once_even_through_nested_groups() {
        let selector = |tags: &[&str]| {
            Outbound::Selector(Selector {
                members: tags.iter().map(|t| (*t).to_owned()).collect(),
                ..Default::default()
            })
        };
        let cfg = Config::builder()
            .outbound("a", transport())
            .outbound("b", transport())
            .outbound("c", transport())
            .outbound("spare", transport())
            .outbound("plain", Outbound::direct())
            .outbound(
                "try",
                Outbound::UrlTest(UrlTest {
                    members: vec!["a".into(), "c".into()],
                    url: "https://example.invalid/".into(),
                    ..Default::default()
                }),
            )
            .outbound("nested", selector(&["try", "b"]))
            .outbound("fallback", selector(&["plain", "nested", "a"]))
            .outbound("unused", selector(&["spare"]))
            .routing(Routing {
                default: "fallback".into(),
                rules: vec![via("b", 443), via("nested", 80)],
                ..Default::default()
            })
            .build()
            .unwrap();
        assert_eq!(Snapshot::network_routes(&cfg), 3);
    }

    #[test]
    fn an_implicit_default_counts_but_a_reject_rule_cannot_add_a_route() {
        let cfg = Config::builder()
            .outbound("a", transport())
            .outbound("spare", transport())
            .routing(Routing {
                rules: vec![Rule::new(Traffic::default(), Action::Reject)],
                ..Default::default()
            })
            .build()
            .unwrap();
        assert_eq!(Snapshot::network_routes(&cfg), 1);
    }
}
