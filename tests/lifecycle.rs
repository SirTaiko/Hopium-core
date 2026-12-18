use hopium_core::{Apply, Config, Engine, Mode};
use serde_json::json;
use std::{io, net::SocketAddr, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream, UdpSocket},
    time::timeout,
};

fn cfg(interrupt: bool, deny: bool) -> Config {
    let mut rules = vec![json!({"clash_mode":"Direct","outbound":"direct"})];
    if deny {
        rules.push(json!({"action":"reject","network":"tcp"}));
    }
    Config::parse(&json!({
        "inbounds":[{"type":"socks","tag":"test","listen":"127.0.0.1","listen_port":0}],
        "outbounds":[{"type":"selector","tag":"choice","outbounds":["direct","deny"],"interrupt_exist_connections":interrupt},
                     {"type":"block","tag":"deny"},{"type":"direct","tag":"direct"}],
        "route":{"rules":rules,"final":"choice"}
    }).to_string()).unwrap()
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
    let cfg = Config::parse(
        r#"{"inbounds":[{"type":"socks"}],"outbounds":[{"type":"direct","tag":"hijack-dns"}]}"#,
    )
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
            engine.apply(Config::parse("{}").unwrap()).await.unwrap(),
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
    for (value, path) in [
        (
            r#"{"outbounds":[{"type":"direct","tls":{"private_key":"never-print"}}]}"#,
            "$/outbounds/0/tls",
        ),
        (
            r#"{"outbounds":[{"type":"selector","tag":"s","outbounds":["s"]}]}"#,
            "$/outbounds/0/outbounds",
        ),
        (
            r#"{"outbounds":[{"type":"selector","outbounds":["missing"]}]}"#,
            "$/outbounds/0/outbounds/0",
        ),
        (
            r#"{"inbounds":[{"type":"mixed","tag":"x"},{"type":"socks","tag":"x"}]}"#,
            "$/inbounds/1/tag",
        ),
        (
            r#"{"inbounds":[{"type":"http","listen_port":80},{"type":"mixed","listen":"0.0.0.0","listen_port":80}]}"#,
            "$/inbounds/1/listen_port",
        ),
        (r#"{"route":{"final":"never-print"}}"#, "$/route/final"),
        (
            r#"{"dns":{"servers":[{"type":"udp","server":"127.0.0.1","detour":"unknown"}]}}"#,
            "$/dns/servers/0/detour",
        ),
    ] {
        let e = Config::parse(value).err().unwrap();
        assert_eq!(e.path, path, "{e}");
        assert!(!e.to_string().contains("never-print"));
    }
    assert!(Config::parse(r#"{"route":{},"route":{}}"#).is_err());
    Config::parse(
        r#"{"inbounds":[{"type":"mixed","tag":"a"}],"outbounds":[{"type":"direct","tag":"a"}]}"#,
    )
    .unwrap();
}
#[tokio::test]
async fn failed_start_releases_earlier_listeners() {
    let busy = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let free = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = free.local_addr().unwrap();
    drop(free);
    let cfg = Config::parse(
        &json!({"inbounds":[{"type":"mixed","listen_port":addr.port()},
        {"type":"mixed","listen_port":busy.local_addr().unwrap().port()}]})
        .to_string(),
    )
    .unwrap();
    assert!(Engine::start(cfg).await.is_err());
    TcpListener::bind(addr).await.unwrap();
}
#[tokio::test]
async fn urltest_retries_a_probe_invalidated_mid_request() -> io::Result<()> {
    let web = TcpListener::bind("127.0.0.1:0").await?;
    let cfg = Config::parse(
        &json!({"outbounds":[
            {"type":"urltest","tag":"auto","outbounds":["direct"],
             "url":format!("http://{}/health", web.local_addr()?), "interval":"1m"},
            {"type":"direct","tag":"direct"}
        ]})
        .to_string(),
    )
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
    timeout(Duration::from_secs(8),async{
        let web=TcpListener::bind("127.0.0.1:0").await.unwrap();
        let http_port=web.local_addr().unwrap().port();
        tokio::spawn(async move{loop{
            let(mut c,_)=web.accept().await.unwrap();
            tokio::spawn(async move{let mut b=[0;512];let n=c.read(&mut b).await.unwrap();
                assert!(b[..n].starts_with(b"HEAD /health "));
                c.write_all(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n").await.unwrap();
            });
        }});
        let busy=TcpListener::bind("127.0.0.1:0").await.unwrap();let bad=busy.local_addr().unwrap().port();
        // Keep the address reserved and close every attempt without a SOCKS handshake.
        tokio::spawn(async move{loop{drop(busy.accept().await.unwrap());}});
        let cfg=Config::parse(&json!({"inbounds":[{"type":"socks","tag":"in"}],"outbounds":[
            {"type":"urltest","tag":"auto","outbounds":["broken","good"],"url":format!("http://127.0.0.1:{http_port}/health"),"interval":"1s"},
            {"type":"socks","tag":"broken","server":"127.0.0.1","server_port":bad,"network":"tcp"},
            {"type":"direct","tag":"good"}]}).to_string()).unwrap();
        let engine=Engine::start(cfg).await.unwrap();
        while !engine.probe_delays("auto").unwrap().contains_key("good"){tokio::time::sleep(Duration::from_millis(10)).await;}
        let address=echo().await;
        let mut c=connect(engine.listeners()[0].1,address).await.unwrap();roundtrip(&mut c).await;
        assert_eq!(engine.connections()[0].outbound,"good");
        engine.shutdown().await;
    }).await.unwrap()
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
    let parse = |value: serde_json::Value| Config::parse(&value.to_string()).unwrap();

    timeout(Duration::from_secs(15), async {
        let server = Engine::start(parse(json!({
            "optimisation":"server",
            "inbounds":[{"type":"hysteria2","tag":"wire","listen":"127.0.0.1","listen_port":0,
                "users":[{"password":password}],
                "tls":{"enabled":true,"certificate":cert,"key":key.serialize_pem()}}]
        })))
        .await
        .unwrap();
        let client = Engine::start(parse(json!({
            "inbounds":[{"type":"socks","tag":"plain"},{"type":"socks","tag":"inspect"}],
            "outbounds":[{"type":"hysteria2","tag":"hy","server":"127.0.0.1",
                "server_port":server.listeners()[0].1.port(),"password":password,
                "tls":{"enabled":true,"server_name":"localhost","certificate":cert}},
                {"type":"block","tag":"deny"}],
            "route":{"rules":[{"inbound":"plain","outbound":"hy"},
                {"action":"sniff","sniffer":["http"]},{"protocol":"http","outbound":"hy"}],
                "final":"deny"}
        })))
        .await
        .unwrap();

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
    let cfg = r#"{"dns":{"servers":[{"type":"tls","server":"127.0.0.1","tls":{"enabled":true,"certificate_path":"ca.pem"}}]}}"#;
    assert_eq!(
        Config::parse_at(cfg, dir.path()).err().unwrap().path,
        "$/dns/servers/0/tls/certificate_path"
    );
    std::fs::remove_file(&fifo).unwrap();
    let file = std::fs::File::create(fifo).unwrap();
    file.set_len(1_048_577).unwrap();
    assert_eq!(
        Config::parse_at(cfg, dir.path()).err().unwrap().path,
        "$/dns/servers/0/tls/certificate_path"
    );
}

#[cfg(feature = "vless-inbound")]
#[tokio::test]
async fn atomic_controls_and_traffic_after_close() {
    use hopium_core::{Control, RouteTraffic};

    timeout(Duration::from_secs(8), async {
        let id = "11111111-2222-4333-8444-555555555555";
        let server_config = json!({
            "inbounds":[{"type":"vless","tag":"wire","listen":"127.0.0.1","listen_port":0,
                "users":[{"uuid":id}]}]
        });
        let parse = |value: &serde_json::Value| Config::parse(&value.to_string()).unwrap();
        let server = Engine::start(parse(&server_config)).await.unwrap();
        let (tag, addr) = &server.listeners()[0];
        assert_eq!(tag, "wire");
        let desktop = json!({
            "inbounds":[{"type":"socks","tag":"local","listen":"127.0.0.1","listen_port":0}],
            "outbounds":[
                {"type":"direct","tag":"direct"},
                {"type":"vless","tag":"remote","server":"127.0.0.1","server_port":addr.port(),
                    "uuid":id,"network":"tcp"},
                {"type":"urltest","tag":"auto","outbounds":["remote"],"url":"http://127.0.0.1:1"},
                {"type":"selector","tag":"vpn","outbounds":["direct","auto"],
                    "interrupt_exist_connections":true}],
            "route":{"rules":[{"clash_mode":"Direct","outbound":"direct"}],"final":"vpn"}
        });
        let control = |mode, member: &str| Control {
            mode: Some(mode),
            selectors: [("vpn".into(), member.into())].into(),
            ..Default::default()
        };
        let core = Engine::start_controlled(parse(&desktop), control(Mode::Direct, "direct"))
            .await
            .unwrap();
        let proxy = core.listeners()[0].1;
        let target = echo().await;
        assert_eq!(core.status().mode, Mode::Direct);
        let mut direct = connect(proxy, target).await.unwrap();
        roundtrip(&mut direct).await;

        assert!(
            core.apply_controlled(parse(&desktop), Some(1), control(Mode::Rule, "missing"))
                .await
                .is_err()
        );
        assert_eq!(core.status().mode, Mode::Direct);
        assert_eq!(core.status().revision, 1);
        assert_eq!(
            core.apply_controlled(parse(&desktop), Some(1), control(Mode::Rule, "auto"))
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
            let config = json!({
                "inbounds":[{"type":"socks","listen":"127.0.0.1","listen_port":0}],
                "outbounds":[{"type":"vless","tag":"plain","network":"tcp","server":"127.0.0.1",
                    "server_port":peer.local_addr().unwrap().port(),"uuid":id.to_string()}]
            });
            let engine = Engine::start(Config::parse(&config.to_string()).unwrap())
                .await
                .unwrap();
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
