use super::*;
use crate::options::{Dns, DnsEndpoint, Endpoint, Strategy};
use bytes::Bytes;
use hickory_proto::rr::{
    Record,
    rdata::{A, CNAME},
};
use http_body_util::{BodyExt, Full};
use hyper_util::rt::{TokioExecutor, TokioIo};
use std::net::Ipv4Addr;
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::{
    TlsAcceptor,
    rustls::{
        self,
        pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer},
    },
};

fn udp(port: u16, detour: bool) -> DnsServer {
    let mut server = DnsEndpoint::new(Endpoint::new("127.0.0.1", port));
    server.detour = detour.then(|| "vpn".into());
    DnsServer::Udp(server)
}

fn ipv4() -> Dns {
    Dns {
        strategy: Strategy::Ipv4Only,
        ..Dns::default()
    }
}

fn resolver(cfg: Dns) -> Resolver {
    let mut cfg = DnsConfig::prepare(cfg, Path::new(".")).unwrap();
    cfg.validate(&HashMap::from([("vpn".to_owned(), 0)]))
        .unwrap();
    Resolver::new(cfg, Default::default()).unwrap()
}
fn answer(bytes: &[u8], ip: Ipv4Addr) -> Vec<u8> {
    let mut msg = Message::from_vec(bytes).unwrap();
    let q = msg.query().unwrap().name().clone();
    msg.set_message_type(MessageType::Response);
    // Reject unrelated answers even when they precede the requested RRset.
    msg.add_answer(Record::from_rdata(
        Name::from_ascii("unrelated.invalid.").unwrap(),
        60,
        RData::A(A(Ipv4Addr::LOCALHOST)),
    ));
    let alias = Name::from_ascii("answer.test.").unwrap();
    msg.add_answer(Record::from_rdata(
        q,
        60,
        RData::CNAME(CNAME(alias.clone())),
    ));
    msg.add_answer(Record::from_rdata(alias, 30, RData::A(A(ip))));
    msg.to_vec().unwrap()
}
#[derive(Default)]
struct Egress {
    calls: Mutex<Vec<(SocketAddr, Option<String>)>>,
}
impl DnsDial for Egress {
    async fn udp<'a>(
        &'a self,
        destination: SocketAddr,
        detour: Option<&'a str>,
        request: &'a [u8],
        _: tokio::time::Instant,
    ) -> io::Result<Vec<u8>> {
        self.calls
            .lock()
            .unwrap()
            .push((destination, detour.map(str::to_owned)));
        if destination.port() == 5303 {
            return Err(io::Error::other("egress unavailable"));
        }
        if matches!(destination.port(), 5304 | 5305) {
            use hickory_proto::rr::rdata::opt::EdnsOption;
            let mut response = Message::from_vec(&answer(request, Ipv4Addr::LOCALHOST)).unwrap();
            let option = if destination.port() == 5304 {
                12
            } else {
                65001
            };
            response
                .extensions_mut()
                .as_mut()
                .unwrap()
                .options_mut()
                .insert(EdnsOption::Unknown(option, vec![0; 900]));
            return response.to_vec().map_err(io::Error::other);
        }
        Ok(answer(
            request,
            if detour.is_some() {
                Ipv4Addr::new(192, 0, 2, 1)
            } else {
                Ipv4Addr::new(192, 0, 2, 2)
            },
        ))
    }
    async fn tcp<'a>(
        &'a self,
        destination: SocketAddr,
        detour: Option<&'a str>,
        _: tokio::time::Instant,
    ) -> io::Result<Stream> {
        self.calls
            .lock()
            .unwrap()
            .push((destination, detour.map(str::to_owned)));
        Ok(Box::new(TcpStream::connect(destination).await?))
    }
}

struct MultiAddress {
    first: &'static str,
    bootstraps: Mutex<usize>,
    calls: Mutex<Vec<(&'static str, SocketAddr)>>,
}
impl DnsDial for MultiAddress {
    fn bootstrap<'a>(
        &'a self,
        name: &'a str,
        reference: &'a crate::config::ResolverRef,
    ) -> futures_util::future::BoxFuture<'a, io::Result<Vec<IpAddr>>> {
        Box::pin(async move {
            assert_eq!(name, "resolver.test");
            assert_eq!(reference.tag(), "bootstrap");
            *self.bootstraps.lock().unwrap() += 1;
            Ok(vec![
                "192.0.2.1".parse().unwrap(),
                "192.0.2.2".parse().unwrap(),
            ])
        })
    }

    async fn udp(
        &self,
        dest: SocketAddr,
        detour: Option<&str>,
        packet: &[u8],
        _: tokio::time::Instant,
    ) -> io::Result<Vec<u8>> {
        assert_eq!(detour, Some("vpn"));
        self.calls.lock().unwrap().push(("udp", dest));
        if dest.ip() == Ipv4Addr::new(192, 0, 2, 1) {
            match self.first {
                "silent" => return std::future::pending().await,
                "wrong-id" => {
                    let mut reply = answer(packet, Ipv4Addr::UNSPECIFIED);
                    reply[0] ^= 1;
                    return Ok(reply);
                }
                _ => return Err(io::ErrorKind::NetworkUnreachable.into()),
            }
        }
        if self.first == "unreachable" {
            let mut query = Message::from_vec(packet).unwrap();
            return query
                .set_message_type(MessageType::Response)
                .set_truncated(true)
                .to_vec()
                .map_err(io::Error::other);
        }
        Ok(answer(packet, Ipv4Addr::LOCALHOST))
    }

    async fn tcp(
        &self,
        dest: SocketAddr,
        detour: Option<&str>,
        _: tokio::time::Instant,
    ) -> io::Result<Stream> {
        assert_eq!(detour, Some("vpn"));
        self.calls.lock().unwrap().push(("tcp", dest));
        let (client, mut server) = tokio::io::duplex(1024);
        tokio::spawn(async move {
            let mut packet = vec![0; usize::from(server.read_u16().await.unwrap())];
            server.read_exact(&mut packet).await.unwrap();
            let reply = answer(&packet, Ipv4Addr::LOCALHOST);
            server.write_u16(reply.len() as u16).await.unwrap();
            server.write_all(&reply).await.unwrap();
        });
        Ok(Box::new(client))
    }
}

async fn check_multi_address(first: &'static str) -> io::Result<()> {
    let remote = DnsEndpoint {
        endpoint: Endpoint::new("resolver.test", 0),
        detour: Some("vpn".into()),
        resolver: Some(opt::Resolver::new("bootstrap")),
    };
    let resolver = resolver(
        ipv4()
            .server("remote", DnsServer::Udp(remote))
            .server("bootstrap", DnsServer::Local),
    );
    let dial = MultiAddress {
        first,
        bootstraps: Mutex::default(),
        calls: Mutex::default(),
    };
    for _ in 0..2 {
        let ips = resolver.lookup("host.test", None, "Rule", 0, &dial).await?;
        assert_eq!(ips, [IpAddr::V4(Ipv4Addr::LOCALHOST)]);
    }
    let first_ip = "192.0.2.1:53".parse().unwrap();
    let second_ip = "192.0.2.2:53".parse().unwrap();
    let mut expected = vec![("udp", first_ip), ("udp", second_ip)];
    if first == "unreachable" {
        expected.push(("tcp", second_ip));
    }
    assert_eq!(*dial.calls.lock().unwrap(), expected);
    assert_eq!(*dial.bootstraps.lock().unwrap(), 1);
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn silent_dns_address_leaves_time_for_the_next_one() -> io::Result<()> {
    check_multi_address("silent").await
}

#[tokio::test]
async fn mismatched_dns_reply_does_not_hide_the_next_address() -> io::Result<()> {
    check_multi_address("wrong-id").await
}

#[tokio::test]
async fn truncated_dns_retries_the_responding_ip_without_a_second_bootstrap() -> io::Result<()> {
    check_multi_address("unreachable").await
}

#[tokio::test]
async fn oversized_edns_options_respect_udp_limit_and_keep_cached_tcp_reply_intact() {
    use hickory_proto::op::Edns;
    for port in [5304, 5305] {
        let r = resolver(Dns::default().server("test", udp(port, false)));
        let dial = Egress::default();
        let mut query = Message::new();
        let mut edns = Edns::new();
        edns.set_max_payload(512);
        query.set_edns(edns).set_id(15).add_query(Query::query(
            Name::from_ascii("edns.test.").unwrap(),
            RecordType::A,
        ));
        let udp = r
            .exchange_udp(&query.to_vec().unwrap(), "Rule", &dial)
            .await
            .unwrap();
        assert!(
            udp.len() <= 512,
            "truncated UDP response still has {} bytes",
            udp.len()
        );
        let response = Message::from_vec(&udp).unwrap();
        assert_eq!(response.id(), 15);
        assert_eq!(response.queries(), query.queries());
        assert_eq!(response.truncated(), port == 5305);
        assert_eq!(response.answers().is_empty(), port == 5305);
        query.set_id(901);
        let tcp = r
            .exchange(&query.to_vec().unwrap(), "Rule", &dial)
            .await
            .unwrap();
        assert!(tcp.len() > 900);
        let full = Message::from_vec(&tcp).unwrap();
        assert_eq!(full.id(), 901);
        assert!(!full.truncated());
        assert_eq!(full.answers().len(), 3);
        assert_eq!(dial.calls.lock().unwrap().len(), 1);
    }
}
#[tokio::test]
async fn dns_rules_and_lookups_reject_more_than_one_trailing_dot() {
    let r = resolver(ipv4().server("test", udp(0, false)));
    let d = Egress::default();
    assert!(r.lookup("extra.test..", None, "Rule", 0, &d).await.is_err());
    assert!(d.calls.lock().unwrap().is_empty());
    for criteria in [
        DnsMatch {
            domains: vec!["bad.test..".into()],
            ..Default::default()
        },
        DnsMatch {
            domain_suffixes: vec![".bad.test..".into()],
            ..Default::default()
        },
    ] {
        let mut dns = Dns::default().server("sys", DnsServer::Local);
        dns.rules
            .push(opt::DnsRule::new(criteria, DnsAction::Route("sys".into())));
        assert!(crate::Config::builder().dns(dns).build().is_err());
    }
}

#[tokio::test]
async fn cached_lookups_share_the_message_but_wire_ids_and_ttls_are_private() -> io::Result<()> {
    let resolver = resolver(Dns::default().server("test", udp(0, false)));
    let dial = Egress::default();
    let mut query = Message::new();
    query.set_id(19).add_query(Query::query(
        Name::from_ascii("share.test.").unwrap(),
        RecordType::A,
    ));
    let first = resolver.cached_query(&query, 0, 0, &dial).await?;
    let original_id = first.message().id();
    query.set_id(49);
    let second = resolver.cached_query(&query, 0, 0, &dial).await?;
    assert!(std::ptr::eq(first.message(), second.message()));
    let mut outgoing = second.into_reply(query.id());
    assert_eq!(outgoing.id(), 49);
    assert!(outgoing.answers()[0].ttl() <= 30);
    outgoing.answers_mut().clear();
    let third = resolver.cached_query(&query, 0, 0, &dial).await?;
    assert!(std::ptr::eq(first.message(), third.message()));
    assert_eq!(third.message().id(), original_id);
    assert_eq!(third.message().answers()[0].ttl(), 60);
    assert_eq!(dial.calls.lock().unwrap().len(), 1);
    Ok(())
}

#[tokio::test]
async fn direct_mode_only_overrides_known_resolvers() {
    let r = resolver(
        Dns {
            direct_mode_server: "real".into(),
            ..ipv4()
        }
        .server("real", udp(0, false)),
    );
    let dial = Egress::default();
    assert!(
        r.lookup("host.test", Some("missing"), "Direct", 1, &dial)
            .await
            .is_err()
    );
    assert!(dial.calls.lock().unwrap().is_empty());
}

#[tokio::test]
async fn domain_roles_cache_context_and_failed_detour() {
    let r = resolver(
        Dns {
            rules: vec![
                opt::DnsRule::new(
                    DnsMatch {
                        domain_suffixes: vec![".private.test".into()],
                        ..Default::default()
                    },
                    DnsAction::Route("private".into()),
                ),
                opt::DnsRule::new(
                    DnsMatch {
                        domains: vec!["failed.test".into()],
                        ..Default::default()
                    },
                    DnsAction::Route("down".into()),
                ),
            ],
            ..ipv4()
        }
        .server("public", udp(5301, false))
        .server("private", udp(5302, true))
        .server("down", udp(5303, true)),
    );
    let d = Egress::default();
    for (name, expected) in [
        ("private.test", 2),
        ("api.PrIVate.test", 1),
        ("api.private.test.", 1),
        ("notprivate.test", 2),
    ] {
        let got = r.lookup(name, None, "Rule", 1, &d).await.unwrap();
        assert_eq!(got, vec![IpAddr::V4(Ipv4Addr::new(192, 0, 2, expected))]);
    }
    assert_eq!(d.calls.lock().unwrap().len(), 3);
    r.lookup("api.private.test", None, "Rule", 2, &d)
        .await
        .unwrap();
    r.lookup("api.private.test", Some("public"), "Rule", 2, &d)
        .await
        .unwrap();
    assert!(r.lookup("failed.test", None, "Rule", 2, &d).await.is_err());
    let calls = d.calls.lock().unwrap();
    assert_eq!(calls.len(), 6);
    assert_eq!(calls.last().unwrap().1.as_deref(), Some("vpn"));
}

#[tokio::test]
async fn dot_and_both_doh_versions_verify_tls_and_send_payloads() {
    for protocol in ["dot", "http/1.1", "h2", "wrong-name"] {
        let pair = rcgen::generate_simple_self_signed(vec!["resolver.test".into()]).unwrap();
        let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(pair.signing_key.serialize_der()));
        let mut tls = rustls::ServerConfig::builder_with_provider(super::transport::provider())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![pair.cert.der().clone()], key)
            .unwrap();
        let https = matches!(protocol, "h2" | "http/1.1");
        if https {
            tls.alpn_protocols = vec![protocol.as_bytes().to_vec()];
        }
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = tokio::spawn(async move {
            let acceptor = TlsAcceptor::from(Arc::new(tls));
            for _ in 0..2 {
                let (socket, _) = listener.accept().await.unwrap();
                let handshake = acceptor.accept(socket).await;
                if protocol == "wrong-name" {
                    assert!(handshake.is_err());
                    return;
                }
                let mut socket = handshake.unwrap();
                if https {
                    assert_eq!(
                        socket.get_ref().1.alpn_protocol(),
                        Some(protocol.as_bytes())
                    );
                    let svc = hyper::service::service_fn(
                        |req: hyper::Request<hyper::body::Incoming>| async {
                            assert_eq!(req.method(), "POST");
                            assert_eq!(req.uri().path(), "/lookup");
                            let packet = req.into_body().collect().await?.to_bytes();
                            let data = answer(&packet, Ipv4Addr::new(192, 0, 2, 9));
                            Ok::<_, hyper::Error>(
                                hyper::Response::builder()
                                    .header("content-type", "application/dns-message")
                                    .body(Full::new(Bytes::from(data)))
                                    .unwrap(),
                            )
                        },
                    );
                    if protocol == "h2" {
                        let _ = hyper::server::conn::http2::Builder::new(TokioExecutor::new())
                            .serve_connection(TokioIo::new(socket), svc)
                            .await;
                    } else {
                        let _ = hyper::server::conn::http1::Builder::new()
                            .serve_connection(TokioIo::new(socket), svc)
                            .await;
                    }
                } else {
                    let mut packet = vec![0; socket.read_u16().await.unwrap().into()];
                    socket.read_exact(&mut packet).await.unwrap();
                    let reply = answer(&packet, Ipv4Addr::new(192, 0, 2, 9));
                    socket.write_u16(reply.len() as u16).await.unwrap();
                    socket.write_all(&reply).await.unwrap();
                    socket.shutdown().await.unwrap();
                }
            }
        });
        let endpoint = DnsEndpoint {
            endpoint: Endpoint::new("127.0.0.1", port),
            detour: Some("vpn".into()),
            resolver: None,
        };
        let tls = opt::ClientTls {
            server_name: if protocol == "wrong-name" {
                "other.test"
            } else {
                "resolver.test"
            }
            .into(),
            certificate: Some(opt::Pem::Inline(pair.cert.pem())),
        };
        let remote = if https {
            DnsServer::Https {
                server: endpoint,
                tls,
                path: "/lookup".into(),
            }
        } else {
            DnsServer::Tls(endpoint, tls)
        };
        let resolver = resolver(ipv4().server("secure", remote));
        let d = Egress::default();
        for name in ["hello.test", "again.test"] {
            let result = resolver.lookup(name, None, "Rule", 0, &d).await;
            if protocol == "wrong-name" {
                assert!(result.is_err());
                break;
            }
            assert_eq!(
                result.unwrap(),
                vec![IpAddr::V4(Ipv4Addr::new(192, 0, 2, 9))]
            );
        }
        let expected = if protocol == "wrong-name" { 1 } else { 2 };
        assert_eq!(d.calls.lock().unwrap().len(), expected);
        assert_eq!(d.calls.lock().unwrap()[0].1.as_deref(), Some("vpn"));
        tokio::time::timeout(Duration::from_secs(2), server)
            .await
            .unwrap()
            .unwrap();
    }
}

#[tokio::test]
#[cfg(feature = "fakeip")]
async fn fakeip_survives_reload_without_reassigning_live_addresses() {
    let cache =
        std::env::temp_dir().join(format!("hopium-test-{:016x}.db", getrandom::u64().unwrap()));
    let mut filename = cache.as_os_str().to_owned();
    filename.push(".hopium-fakeip.sqlite3");
    let sidecar = Path::new(&filename);
    let dns = Dns {
        rules: vec![
            opt::DnsRule::new(
                DnsMatch {
                    query_types: vec![RecordType::A],
                    ..Default::default()
                },
                DnsAction::Route("synthetic".into()),
            ),
            opt::DnsRule::new(
                DnsMatch {
                    query_types: vec![RecordType::HTTPS, RecordType::SVCB],
                    ..Default::default()
                },
                DnsAction::NoData,
            ),
        ],
        ..ipv4()
    }
    .server("real", udp(0, false))
    .server(
        "synthetic",
        DnsServer::FakeIp {
            range: "198.18.0.0/29".parse().unwrap(),
            migration: Default::default(),
        },
    );
    let mut cfg = DnsConfig::prepare(dns, Path::new(".")).unwrap();
    assert!(cfg.clone().validate(&HashMap::new()).is_err());
    cfg.configure_cache(Some(cache.clone()));
    cfg.validate(&HashMap::new()).unwrap();
    assert!(!cache.exists() && !sidecar.exists());
    let make_query = |name: &str, ty: RecordType| {
        let mut m = Message::new();
        m.set_id(901)
            .set_recursion_desired(true)
            .add_query(Query::query(Name::from_ascii(name).unwrap(), ty));
        m.to_vec().unwrap()
    };
    async fn lookup_fake(r: &Resolver, packet: Vec<u8>, dns: &Egress) -> IpAddr {
        let wire = r.exchange_udp(&packet, "Rule", dns).await.unwrap();
        let m = Message::from_vec(&wire).unwrap();
        assert_eq!(m.id(), 901);
        let RData::A(a) = m.answers()[0].data() else {
            panic!("expected FakeIP A record")
        };
        IpAddr::V4(a.0)
    }
    let dns = Egress::default();
    let first = Resolver::new(cfg.clone(), Default::default()).unwrap();
    let a = lookup_fake(&first, make_query("ONE.test.", RecordType::A), &dns).await;
    assert_eq!(first.reverse(a).await.unwrap().as_deref(), Some("one.test"));
    assert!(first.reverse("198.18.0.6".parse().unwrap()).await.is_err());
    assert!(
        first
            .reverse("192.0.2.1".parse().unwrap())
            .await
            .unwrap()
            .is_none()
    );
    let second = Resolver::new(cfg.clone(), Default::default()).unwrap();
    let (b, c) = tokio::join!(
        lookup_fake(&first, make_query("b.test.", RecordType::A), &dns),
        lookup_fake(&second, make_query("c.test.", RecordType::A), &dns)
    );
    assert_ne!(b, c);
    drop(first);
    drop(second);
    let restarted = Resolver::new(cfg.clone(), Default::default()).unwrap();
    assert_eq!(
        a,
        lookup_fake(&restarted, make_query("one.test.", RecordType::A), &dns).await
    );
    assert_eq!(
        restarted.reverse(b).await.unwrap().as_deref(),
        Some("b.test")
    );
    let nodata = restarted
        .exchange(&make_query("one.test.", RecordType::HTTPS), "Rule", &dns)
        .await
        .unwrap();
    assert!(Message::from_vec(&nodata).unwrap().answers().is_empty());
    assert!(dns.calls.lock().unwrap().is_empty());
    assert_eq!(
        restarted
            .lookup("one.test", None, "Rule", 1, &dns)
            .await
            .unwrap(),
        vec![IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2))]
    );
    for name in ["d.test.", "e.test."] {
        lookup_fake(&restarted, make_query(name, RecordType::A), &dns).await;
    }
    assert!(
        restarted
            .exchange(&make_query("exhausted.test.", RecordType::A), "Rule", &dns)
            .await
            .is_err()
    );
    assert_eq!(
        restarted.reverse(a).await.unwrap().as_deref(),
        Some("one.test")
    );
    drop(restarted);
    cfg.servers[1].inet4_range = Some("198.18.0.8/29".parse().unwrap());
    assert!(Resolver::new(cfg, Default::default()).is_err());
    assert!(!cache.exists());
    let mut marker = sidecar.as_os_str().to_owned();
    marker.push(".owner");
    std::fs::remove_file(marker).unwrap();
    std::fs::remove_file(sidecar).unwrap();
}

#[tokio::test]
async fn logical_inversion_and_regex_route_to_explicit_system_dns() {
    let regex = |expr: &str| DnsMatch {
        domain_regex: vec![expr.into()],
        ..Default::default()
    };
    let when = Condition::All(vec![
        Condition::Match(regex("^local.*$")),
        !Condition::Match(DnsMatch {
            domains: vec!["local-excluded".into()],
            ..Default::default()
        }),
    ]);
    let r = resolver(
        Dns {
            rules: vec![opt::DnsRule::new(when, DnsAction::Route("system".into()))],
            ..ipv4()
        }
        .server("public", udp(0, false))
        .server("system", DnsServer::Local),
    );
    let d = Egress::default();
    let addresses = r.lookup("localhost", None, "Rule", 1, &d).await.unwrap();
    assert!(addresses.iter().all(|ip| ip.is_loopback()));
    assert!(d.calls.lock().unwrap().is_empty());
    assert_eq!(
        r.lookup("local-excluded", None, "Rule", 1, &d)
            .await
            .unwrap()[0],
        IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2))
    );
    let mut invalid = Dns::default().server("sys", DnsServer::Local);
    invalid.rules.push(opt::DnsRule::new(
        regex("["),
        DnsAction::Route("sys".into()),
    ));
    assert_eq!(
        DnsConfig::prepare(invalid, Path::new("."))
            .err()
            .unwrap()
            .path,
        "$/dns/rules/0/domain_regex"
    );
}
