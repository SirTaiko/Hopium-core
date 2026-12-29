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
