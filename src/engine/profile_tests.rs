use super::*;
use crate::{process::Peer, sniff::Found};
use hickory_proto::{
    op::{Message, Query},
    rr::{Name, RData, RecordType},
};
use std::{
    net::{IpAddr, Ipv4Addr},
    path::Path,
};

/// Exercise the same eight combinations of resolver policy, IP strategy and
/// outbound protocol in the engine. Full captured JSON profiles live with the CLI.
fn profile(legacy: bool, hy2: bool, ipv6: bool, app: &str, root: &Path) -> Config {
    use crate::options as o;
    let strategy = if ipv6 {
        o::Strategy::PreferIpv4
    } else {
        o::Strategy::Ipv4Only
    };
    let direct = || o::Action::Route("out-direct-1".into());
    let vpn = || o::Action::Route("out-selector-1".into());
    let dns_route = |tag: &str| o::DnsAction::Route(tag.into());
    let mut dns = o::Dns {
        strategy,
        default: if legacy { "dns-https-1" } else { "dns-local-1" }.into(),
        direct_mode_server: "dns-local-1".into(),
        rules: vec![o::DnsRule::new(
            o::DnsMatch {
                mode: Some(Mode::Direct),
                ..Default::default()
            },
            dns_route("dns-local-1"),
        )],
        ..Default::default()
    }
    .server(
        "dns-https-1",
        o::DnsServer::Https {
            server: o::DnsEndpoint::new(o::Endpoint::new("192.0.2.53", 443)),
            tls: o::ClientTls {
                server_name: "resolver.test".into(),
                ..Default::default()
            },
            path: "/dns-query".into(),
        },
    )
    .server("dns-local-1", o::DnsServer::Local);
    if !legacy {
        dns = dns.server(
            "dns-fakeip-1",
            o::DnsServer::FakeIp {
                range: "198.18.0.0/15".parse().unwrap(),
                migration: Default::default(),
            },
        );
        let mut fake = o::Condition::Match(o::DnsMatch {
            query_types: vec![RecordType::A],
            ..Default::default()
        });
        if cfg!(windows) {
            fake = o::Condition::All(vec![
                fake,
                !o::Condition::Match(o::DnsMatch {
                    domains: vec!["dns.msftncsi.com".into()],
                    ..Default::default()
                }),
            ]);
        }
        dns.rules
            .push(o::DnsRule::new(fake, dns_route("dns-fakeip-1")));
        dns.rules.push(o::DnsRule::new(
            o::DnsMatch {
                domain_suffixes: vec![VPN_NAME.into()],
                ..Default::default()
            },
            dns_route("dns-https-1"),
        ));
    }
    let suffix = |name: &str| o::Traffic {
        domain_suffixes: vec![name.into()],
        ..Default::default()
    };
    let process = || o::Traffic {
        processes: vec![app.into()],
        ..Default::default()
    };
    let only_names = || {
        !o::Condition::Match(o::Traffic {
            prefixes: if ipv6 {
                vec!["0.0.0.0/0".parse().unwrap(), "::/0".parse().unwrap()]
            } else {
                vec!["0.0.0.0/0".parse().unwrap()]
            },
            ..Default::default()
        })
    };
    let resolve = |criteria: o::Traffic, server: &str| {
        o::Rule::new(
            o::Condition::All(vec![only_names(), o::Condition::Match(criteria)]),
            o::Action::Resolve {
                server: Some(server.into()),
                strategy,
            },
        )
    };
    let mut rules = vec![
        o::Rule::new(
            o::Traffic {
                ports: vec![53],
                ..Default::default()
            },
            o::Action::HijackDns,
        ),
        o::Rule::new(
            o::Traffic {
                mode: Some(Mode::Direct),
                ..Default::default()
            },
            direct(),
        ),
        o::Rule::new(
            o::Traffic {
                private_ips: true,
                ..Default::default()
            },
            direct(),
        ),
    ];
    if !legacy {
        rules.push(resolve(suffix(VPN_NAME), "dns-https-1"));
        rules.push(resolve(suffix(DIRECT_NAME), "dns-local-1"));
        rules.push(resolve(process(), "dns-https-1"));
    }
    rules.extend([
        resolve(
            o::Traffic::default(),
            if legacy { "dns-https-1" } else { "dns-local-1" },
        ),
        o::Rule::new(suffix(VPN_NAME), vpn()),
        o::Rule::new(suffix(DIRECT_NAME), direct()),
        o::Rule::new(
            o::Traffic {
                rule_sets: vec!["geo".into()],
                ..Default::default()
            },
            direct(),
        ),
        o::Rule::new(process(), vpn()),
    ]);
    let routing = o::Routing {
        rules,
        rule_sets: vec![o::RuleSet::Local {
            tag: "geo".into(),
            path: "geoip-test.srs".into(),
        }],
        default: "out-direct-1".into(),
        ..Default::default()
    };
    let mut builder = Config::builder()
        .dns(dns)
        .routing(routing)
        .cache(o::Cache {
            path: "cache.db".into(),
            store_fakeip: !legacy,
        })
        .inbound(
            "in-tun-1",
            o::Inbound::Tun(o::Tun {
                address: vec!["192.0.2.1/30".parse().unwrap()],
                dns_mode: o::TunDns::Hijack,
                ..Default::default()
            }),
        )
        .outbound("out-direct-1", o::Outbound::direct());
    let members: Vec<_> = (1..=3).map(|i| format!("out-tunnel-{i}")).collect();
    for (i, tag) in members.iter().enumerate() {
        let endpoint = o::Endpoint::new(format!("192.0.2.{}", 10 + i), 443);
        let tunnel = if hy2 {
            o::Outbound::Hysteria2(o::Hysteria2Client::new(endpoint, "fixture"))
        } else {
            o::Outbound::vless(endpoint, [i as u8; 16])
        };
        builder = builder.outbound(tag, tunnel);
    }
    builder
        .outbound(
            "out-urltest-1",
            o::Outbound::UrlTest(o::UrlTest {
                members: members.clone(),
                ..Default::default()
            }),
        )
        .outbound(
            "out-selector-1",
            o::Outbound::Selector(o::Selector {
                members: [members, vec!["out-urltest-1".into(), "out-direct-1".into()]].concat(),
                ..Default::default()
            }),
        )
        .build_at(root)
        .unwrap()
}

const VPN_NAME: &str = "vpn.example.invalid";
const DIRECT_NAME: &str = "direct.example.invalid";

fn admission_engine(cfg: Config) -> Engine {
    // Use the ordinary generation, resolver, groups, rule sets and flow path.
    // OS listeners and periodic remote jobs have their own integration tests.
    #[cfg(feature = "hysteria2-inbound")]
    let peer_limits = watch::channel(PeerLimits::new(&cfg)).0;
    let tasks = TaskTracker::new();
    let snap =
        Arc::new(Snapshot::new(cfg, crate::platform::Egress::default(), tasks.clone()).unwrap());
    let (shared, _) = Shared::active(snap, tasks, Mode::Rule, Arc::default());
    Engine {
        #[cfg(feature = "hysteria2-inbound")]
        peer_limits,
        #[cfg(all(feature = "hysteria2-inbound", target_os = "linux"))]
        intake: HashMap::new(),
        shared,
        listeners: vec![],
        tun_names: vec![],
        #[cfg(feature = "tun")]
        tuns: HashMap::new(),
    }
}

async fn admit(engine: &Engine, host: &str, process: Option<Peer>) -> Flow {
    engine
        .shared
        .flow_with(
            "in-tun-1",
            &Target::new(host, 443).unwrap(),
            "tcp",
            None,
            process,
            &mut Found::default(),
        )
        .await
        .unwrap()
}
async fn dns_a(ctx: &crate::resolve::Context, name: &str) -> IpAddr {
    let mut q = Message::new();
    q.set_id(314)
        .set_recursion_desired(true)
        .add_query(Query::query(
            Name::from_ascii(format!("{name}.")).unwrap(),
            RecordType::A,
        ));
    let reply =
        Message::from_vec(&ctx.dns_reply(&q.to_vec().unwrap(), true).await.unwrap()).unwrap();
    assert_eq!(reply.id(), 314);
    let RData::A(ip) = reply.answers()[0].data() else {
        panic!("expected an A answer")
    };
    IpAddr::V4(ip.0)
}

#[tokio::test]
async fn native_profiles_select_dns_exit_and_mode_with_both_ip_strategies() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(
        dir.path().join("geoip-test.srs"),
        include_bytes!("../../tests/fixtures/geoip-test.srs"),
    )
    .unwrap();
    let app = std::env::current_exe().unwrap();
    let app = Path::new(&app).file_name().unwrap().to_str().unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let dest = listener.local_addr().unwrap();
    let socket = TcpStream::connect(dest).await.unwrap();
    let local_app = Peer::tcp(socket.local_addr().unwrap(), dest);
    let _accepted = listener.accept().await.unwrap();
    for legacy in [false, true] {
        for hy2 in [false, true] {
            for ipv6 in [false, true] {
                let vpn_name = VPN_NAME.to_owned();
                let direct_name = DIRECT_NAME.to_owned();
                let engine = admission_engine(profile(legacy, hy2, ipv6, app, dir.path()));
                engine.select("out-selector-1", "out-tunnel-2").unwrap();
                let rule = engine.shared.live.lock().unwrap().context();
                let resolver = rule.snapshot.resolver.as_ref().unwrap();
                let unlisted = "unlisted.example.invalid";
                let geo = "geographic.example.invalid";
                let mut labels = HashMap::new();
                for name in [&*vpn_name, &direct_name, unlisted, geo, "dns.msftncsi.com"] {
                    let answers = resolver.fixture_answers(name, rule.epoch, name == geo);
                    if name != geo {
                        labels = answers;
                    }
                }
                let dns_vpn = "dns-https-1";
                let dns_direct = if legacy { "dns-https-1" } else { "dns-local-1" };
                for (host, peer, expected_dns, expected_out) in [
                    (&*vpn_name, None, dns_vpn, "out-tunnel-2"),
                    (&*direct_name, Some(local_app), dns_direct, "out-direct-1"),
                    (unlisted, Some(local_app), dns_vpn, "out-tunnel-2"),
                    (unlisted, None, dns_direct, "out-direct-1"),
                ] {
                    let flow = admit(&engine, host, peer).await;
                    assert_eq!(flow.out().unwrap().tag, expected_out);
                    assert_eq!(flow.addresses[0], labels[expected_dns]);
                    assert_eq!(flow.addresses.len(), if ipv6 { 2 } else { 1 });
                }
                let flow = admit(&engine, geo, Some(local_app)).await;
                assert_eq!(flow.addresses[0], IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)));
                assert_eq!(flow.out().unwrap().tag, "out-direct-1");
                let raw = dns_a(&rule, &vpn_name).await;
                if legacy {
                    assert_eq!(raw, labels[dns_vpn]);
                } else {
                    assert!(
                        "198.18.0.0/15"
                            .parse::<ipnet::IpNet>()
                            .unwrap()
                            .contains(&raw)
                    );
                    assert_eq!(
                        resolver.reverse(raw).await.unwrap().as_deref(),
                        Some(vpn_name.as_str())
                    );
                    assert_eq!(
                        admit(&engine, &raw.to_string(), None)
                            .await
                            .out()
                            .unwrap()
                            .tag,
                        "out-tunnel-2"
                    );
                }
                if cfg!(windows) && !legacy {
                    assert_eq!(dns_a(&rule, "dns.msftncsi.com").await, labels[dns_direct]);
                }
                engine.select("out-selector-1", "out-direct-1").unwrap();
                engine.set_mode(Mode::Direct);
                let off = engine.shared.live.lock().unwrap().context();
                let direct = resolver.fixture_answers(&vpn_name, off.epoch, false);
                assert_eq!(dns_a(&off, &vpn_name).await, direct["dns-local-1"]);
                let off_flow = admit(&engine, &vpn_name, Some(local_app)).await;
                assert_eq!(off_flow.out().unwrap().tag, "out-direct-1");
                assert!(off_flow.addresses.is_empty());
                let probe = engine
                    .shared
                    .flow(
                        "probe",
                        &Target::new("192.0.2.40", 443).unwrap(),
                        "tcp",
                        Some("out-tunnel-3"),
                    )
                    .await
                    .unwrap();
                assert_eq!(probe.out().unwrap().tag, "out-tunnel-3");
                assert_eq!(engine.status().mode, Mode::Direct);
                engine.shutdown().await;
            }
        }
    }
}
