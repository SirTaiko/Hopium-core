//! Verify the path from an application's DNS query to its subsequent TCP flow.
use hickory_proto::{
    op::{Message, MessageType, Query},
    rr::{Name, RData, Record, RecordType, rdata::A},
};
use hopium_core::options::*;
use hopium_core::{Config, Engine};
use std::{
    io,
    net::{Ipv4Addr, SocketAddr},
    path::PathBuf,
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream, UdpSocket},
    time::timeout,
};

async fn socks(proxy: SocketAddr, address: Ipv4Addr, port: u16) -> io::Result<TcpStream> {
    let mut stream = TcpStream::connect(proxy).await?;
    stream.write_all(&[5, 1, 0]).await?;
    let mut method = [0; 2];
    stream.read_exact(&mut method).await?;
    assert_eq!(method, [5, 0]);
    let mut request = vec![5, 1, 0, 1];
    request.extend(address.octets());
    request.extend(port.to_be_bytes());
    stream.write_all(&request).await?;
    let mut reply = [0; 10];
    stream.read_exact(&mut reply).await?;
    if reply[1] != 0 {
        return Err(io::Error::other("connection refused by proxy"));
    }
    Ok(stream)
}
struct DbFile(PathBuf);
impl Drop for DbFile {
    fn drop(&mut self) {
        let mut marker = self.0.as_os_str().to_owned();
        marker.push(".owner");
        let _ = std::fs::remove_file(marker);
        let _ = std::fs::remove_file(&self.0);
    }
}

#[tokio::test]
async fn persistent_dns_tcp_and_udp_use_the_new_urltest_route_and_cache() -> io::Result<()> {
    let web = TcpListener::bind("127.0.0.1:0").await?;
    let upstream = TcpListener::bind("127.0.0.1:0").await?;
    let at_port = |port| Traffic {
        ports: vec![port],
        ..Default::default()
    };
    let proxy_config = Config::builder()
        .inbound("local", Inbound::socks(([127, 0, 0, 1], 0)))
        .routing(Routing {
            rules: vec![Rule::new(at_port(web.local_addr()?.port()), Action::Reject)],
            ..Default::default()
        });
    let proxy = Engine::start(proxy_config.build().unwrap()).await?;
    let cfg = Config::builder()
        .inbound("local", Inbound::socks(([127, 0, 0, 1], 0)))
        .outbound(
            "auto",
            Outbound::UrlTest(UrlTest {
                members: vec!["via".into(), "direct".into()],
                url: format!("http://{}/", web.local_addr()?),
                ..Default::default()
            }),
        )
        .outbound("via", Outbound::socks(proxy.listeners()[0].1))
        .outbound("direct", Outbound::direct())
        .dns(Dns::default().server(
            "upstream",
            DnsServer::Tcp(DnsEndpoint {
                endpoint: upstream.local_addr()?.into(),
                detour: Some("auto".into()),
                resolver: None,
            }),
        ))
        .routing(Routing {
            rules: vec![Rule::new(at_port(53), Action::HijackDns)],
            ..Default::default()
        });
    let engine = Engine::start(cfg.build().unwrap()).await?;
    let replies = tokio::spawn(async move {
        for last in 1..=2 {
            let (mut client, _) = upstream.accept().await?;
            let mut query = vec![0; usize::from(client.read_u16().await?)];
            client.read_exact(&mut query).await?;
            let mut answer = Message::from_vec(&query).unwrap();
            let name = answer.query().unwrap().name().clone();
            answer
                .set_message_type(MessageType::Response)
                .add_answer(Record::from_rdata(
                    name,
                    60,
                    RData::A(A(Ipv4Addr::new(192, 0, 2, last))),
                ));
            let wire = answer.to_vec().unwrap();
            client.write_u16(wire.len() as u16).await?;
            client.write_all(&wire).await?;
        }
        Ok::<_, io::Error>(())
    });
    timeout(Duration::from_secs(5), async {
        // Hold the successful probe so the first query uses the initial
        // SOCKS member. Switch to Direct while keeping one DNS TCP stream.
        let (mut probe, _) = web.accept().await?;
        let addr = engine.listeners()[0].1;
        let mut dns = socks(addr, Ipv4Addr::new(192, 0, 2, 53), 53).await?;
        let mut control = TcpStream::connect(addr).await?;
        control
            .write_all(&[5, 1, 0, 5, 3, 0, 1, 0, 0, 0, 0, 0, 0])
            .await?;
        let mut assoc = [0; 12];
        control.read_exact(&mut assoc).await?;
        assert_eq!(&assoc[..10], &[5, 0, 5, 0, 0, 1, 127, 0, 0, 1]);
        let udp = UdpSocket::bind("127.0.0.1:0").await?;
        udp.connect((
            Ipv4Addr::LOCALHOST,
            u16::from_be_bytes([assoc[10], assoc[11]]),
        ))
        .await?;
        for (id, expected) in [(1, 1), (2, 1), (3, 2), (4, 2)] {
            if id == 3 {
                let mut header = vec![];
                while !header.ends_with(b"\r\n\r\n") {
                    header.push(probe.read_u8().await?);
                }
                probe
                    .write_all(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n")
                    .await?;
                while engine.groups()[0].selected.as_deref() != Some("direct") {
                    tokio::task::yield_now().await;
                }
            }
            let wire = Message::new()
                .set_id(id)
                .add_query(Query::query(
                    Name::from_ascii("repeat.test.").unwrap(),
                    RecordType::A,
                ))
                .to_vec()
                .unwrap();
            let answer = if id % 2 == 1 {
                dns.write_u16(wire.len() as u16).await?;
                dns.write_all(&wire).await?;
                let mut body = vec![0; usize::from(dns.read_u16().await?)];
                dns.read_exact(&mut body).await?;
                Message::from_vec(&body).unwrap()
            } else {
                let header = [0, 0, 0, 1, 192, 0, 2, 53, 0, 53];
                udp.send(&[header.as_slice(), &wire].concat()).await?;
                let mut response = [0; 1024];
                let n = udp.recv(&mut response).await?;
                assert_eq!(&response[..header.len()], &header);
                Message::from_vec(&response[header.len()..n]).unwrap()
            };
            assert_eq!(answer.id(), id);
            assert_eq!(
                answer.answers()[0].data(),
                &RData::A(A(Ipv4Addr::new(192, 0, 2, expected)))
            );
        }
        replies.await??;
        Ok::<_, io::Error>(())
    })
    .await??;
    engine.shutdown().await;
    proxy.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn fakeip_reverse_and_named_resolve_feed_the_cidr_route() {
    timeout(Duration::from_secs(8), async {
        let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = origin.local_addr().unwrap().port();
        let echo = tokio::spawn(async move {
            for _ in 0..2 {
                let (mut s, _) = origin.accept().await.unwrap();
                let mut b = [0; 7];
                s.read_exact(&mut b).await.unwrap();
                assert_eq!(&b, b"payload");
                s.write_all(b"echo").await.unwrap();
            }
        });
        let dns = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let dns_port = dns.local_addr().unwrap().port();
        let nameserver = tokio::spawn(async move {
            for _ in 0..2 {
                let mut packet = [0; 512];
                let (n, client) = dns.recv_from(&mut packet).await.unwrap();
                let mut reply = Message::from_vec(&packet[..n]).unwrap();
                let q = reply.query().unwrap().clone();
                assert_eq!(
                    q.name(),
                    &Name::from_ascii("allowed.example.invalid.").unwrap()
                );
                assert_eq!(q.query_type(), RecordType::A);
                reply
                    .set_message_type(MessageType::Response)
                    .add_answer(Record::from_rdata(
                        q.name().clone(),
                        0,
                        RData::A(A(Ipv4Addr::LOCALHOST)),
                    ));
                dns.send_to(&reply.to_vec().unwrap(), client).await.unwrap();
            }
        });
        let cache = std::env::temp_dir().join(format!(
            "hopium-test-route-{:016x}.db",
            getrandom::u64().unwrap()
        ));
        let mut path = cache.as_os_str().to_owned();
        path.push(".hopium-fakeip.sqlite3");
        let _cleanup = DbFile(path.into());
        let conf = Config::builder()
            .inbound("app", Inbound::socks(([127, 0, 0, 1], 0)))
            .outbound("allowed", Outbound::direct())
            .outbound("denied", Outbound::Block)
            .cache(Cache {
                path: cache.clone(),
                store_fakeip: true,
            })
            .dns(
                Dns {
                    strategy: Strategy::PreferIpv6,
                    rules: vec![DnsRule::new(
                        DnsMatch {
                            query_types: vec![RecordType::A],
                            ..Default::default()
                        },
                        DnsAction::Route("fake".into()),
                    )],
                    ..Default::default()
                }
                .server(
                    "unused",
                    DnsServer::Udp(DnsEndpoint {
                        endpoint: Endpoint::new("192.0.2.100", 0),
                        detour: Some("denied".into()),
                        resolver: None,
                    }),
                )
                .server(
                    "internal",
                    DnsServer::Udp(DnsEndpoint::new(Endpoint::new("127.0.0.1", dns_port))),
                )
                .server(
                    "fake",
                    DnsServer::FakeIp {
                        range: "198.18.0.0/29".parse().unwrap(),
                        migration: Default::default(),
                    },
                ),
            )
            .routing(Routing {
                default: "denied".into(),
                rules: vec![
                    Rule::new(
                        Traffic {
                            ports: vec![53],
                            ..Default::default()
                        },
                        Action::HijackDns,
                    ),
                    Rule::new(
                        Traffic {
                            domains: vec!["allowed.example.invalid".into()],
                            ..Default::default()
                        },
                        Action::Resolve {
                            server: Some("internal".into()),
                            strategy: Strategy::Ipv4Only,
                        },
                    ),
                    Rule::new(
                        Traffic {
                            prefixes: vec!["127.0.0.1/32".parse().unwrap()],
                            ..Default::default()
                        },
                        Action::Route("allowed".into()),
                    ),
                ],
                ..Default::default()
            });
        let mut fake = None;
        for _ in 0..2 {
            let engine = Engine::start(conf.clone().build().unwrap()).await.unwrap();
            let proxy = engine.listeners()[0].1;
            if fake.is_none() {
                let mut tcp = socks(proxy, "192.0.2.53".parse().unwrap(), 53)
                    .await
                    .unwrap();
                let mut msg = Message::new();
                msg.set_id(73).add_query(Query::query(
                    Name::from_ascii("allowed.example.invalid.").unwrap(),
                    RecordType::A,
                ));
                let wire = msg.to_vec().unwrap();
                tcp.write_u16(wire.len() as u16).await.unwrap();
                tcp.write_all(&wire).await.unwrap();
                let n = tcp.read_u16().await.unwrap();
                let mut reply = vec![0; usize::from(n)];
                tcp.read_exact(&mut reply).await.unwrap();
                let parsed = Message::from_vec(&reply).unwrap();
                assert_eq!(parsed.id(), 73);
                let RData::A(ip) = parsed.answers()[0].data() else {
                    panic!("expected FakeIP")
                };
                assert_eq!(ip.0, Ipv4Addr::new(198, 18, 0, 2));
                fake = Some(ip.0);
            }
            // An unissued address from the pool cannot take a direct route.
            assert!(
                socks(proxy, Ipv4Addr::new(198, 18, 0, 6), port)
                    .await
                    .is_err()
            );
            let mut connection = socks(proxy, fake.unwrap(), port).await.unwrap();
            connection.write_all(b"payload").await.unwrap();
            let mut data = [0; 4];
            connection.read_exact(&mut data).await.unwrap();
            assert_eq!(&data, b"echo");
            drop(connection);
            engine.shutdown().await;
        }
        echo.await.unwrap();
        nameserver.await.unwrap();
        assert!(!cache.exists());
    })
    .await
    .unwrap();
}
