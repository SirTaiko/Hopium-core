//! Exercise the public API without a CLI, configuration document or I/O runtime.
use hopium_core::{Config, ConfigError, options::*};
use std::time::Duration;

fn failure(builder: ConfigBuilder) -> ConfigError {
    builder.build().err().expect("invalid settings accepted")
}

#[test]
fn build_does_not_bind_and_checks_host_reservations() {
    let host = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let address = host.local_addr().unwrap();
    let mut builder = Config::builder().inbound("proxy", Inbound::mixed(address));
    builder.clone().build().unwrap();
    builder.reserved_tcp.push(address);
    assert_eq!(failure(builder).path, "$/inbounds/0/listen_port");
}

#[test]
fn typed_lists_and_selector_members_are_checked_before_start() {
    let mut listeners = Config::builder();
    for _ in 0..128 {
        listeners = listeners.inbound("", Inbound::socks(([127, 0, 0, 1], 0)));
    }
    listeners.clone().build().unwrap();
    assert_eq!(
        failure(listeners.inbound("", Inbound::http(([127, 0, 0, 1], 0)))).path,
        "$/inbounds"
    );
    for members in [vec![], vec!["".into()], vec!["ok".into(), "ok".into()]] {
        let group = Outbound::Selector(Selector {
            members,
            ..Default::default()
        });
        let error = failure(
            Config::builder()
                .outbound("ok", Outbound::direct())
                .outbound("select", group),
        );
        assert_eq!(error.path, "$/outbounds/1/outbounds");
    }
    let mut builder = Config::builder();
    for _ in 0..1025 {
        builder = builder.outbound("", Outbound::direct());
    }
    assert_eq!(failure(builder).path, "$/outbounds");
}

#[test]
fn native_socket_options_and_credentials_reject_invalid_values() {
    for endpoint in [Endpoint::new("", 443), Endpoint::new("remote.example", 0)] {
        assert!(
            Config::builder()
                .outbound("proxy", Outbound::socks(endpoint))
                .build()
                .is_err()
        );
    }
    let mut opts = DialOptions::default();
    opts.tcp.idle = Duration::from_millis(500);
    assert_eq!(
        failure(Config::builder().outbound("direct", Outbound::Direct(opts))).path,
        "$/outbounds/0/tcp_keep_alive"
    );
    let invalid = SocksClient {
        endpoint: Endpoint::new("127.0.0.1", 1080),
        credentials: Some(Credentials {
            username: String::new(),
            password: "do-not-print".into(),
        }),
        dial: DialOptions::default(),
    };
    let error = failure(Config::builder().outbound("test", Outbound::Socks(invalid)));
    assert_eq!(error.path, "$/outbounds/0/username");
    assert!(!format!("{error:?}").contains("do-not-print"));
}

#[test]
fn empty_and_deep_groups_fail_for_traffic_and_dns() {
    fn nested<T>(leaf: T, count: usize) -> Condition<T> {
        (0..count).fold(Condition::Match(leaf), |inner, _| {
            !Condition::Any(vec![inner])
        })
    }
    let route = |when| {
        Config::builder()
            .routing(Routing {
                rules: vec![Rule::new(when, Action::Reject)],
                ..Default::default()
            })
            .build()
    };
    let dns = |when| {
        Config::builder()
            .dns(
                Dns {
                    rules: vec![DnsRule::new(when, DnsAction::NoData)],
                    ..Default::default()
                }
                .server("local", DnsServer::Local),
            )
            .build()
    };
    assert!(route(Condition::All(vec![])).is_err());
    assert!(dns(Condition::Any(vec![])).is_err());
    for depth in [0, 1, 15, 16, 24] {
        assert_eq!(route(nested(Traffic::default(), depth)).is_ok(), depth < 16);
        let criteria = DnsMatch {
            query_types: vec![RecordType::A],
            ..Default::default()
        };
        assert_eq!(dns(nested(criteria, depth)).is_ok(), depth < 16);
    }
}

#[test]
fn disabled_features_and_invalid_tun_options_fail_during_build() {
    let tune = |tun| Config::builder().inbound("test", Inbound::Tun(tun)).build();
    let valid = Tun {
        address: vec!["192.0.2.1/30".parse().unwrap()],
        ..Default::default()
    };
    assert_eq!(tune(valid.clone()).is_ok(), cfg!(feature = "tun"));
    for invalid in [
        Tun {
            interface_name: "bad name".into(),
            ..valid.clone()
        },
        Tun {
            interface_name: "a".repeat(16),
            ..valid.clone()
        },
        Tun {
            mtu: 1279,
            ..valid.clone()
        },
        Tun {
            iproute2_rule_index: 32761,
            auto_route: true,
            dns_mode: TunDns::Disabled,
            ..valid.clone()
        },
        Tun {
            iproute2_table_index: u32::MAX,
            auto_route: true,
            dns_mode: TunDns::Disabled,
            ..valid
        },
    ] {
        assert!(tune(invalid).is_err());
    }
    let vless = VlessServer {
        listen: ([127, 0, 0, 1], 0).into(),
        users: vec![[1; 16]],
        reality: None,
    };
    assert_eq!(
        Config::builder()
            .inbound("test", Inbound::Vless(vless))
            .build()
            .is_ok(),
        cfg!(feature = "vless-inbound")
    );
    let process = Traffic {
        processes: vec!["app".into()],
        ..Default::default()
    };
    let routing = Routing {
        rules: vec![Rule::new(process, Action::Reject)],
        ..Default::default()
    };
    assert_eq!(
        Config::builder().routing(routing).build().is_ok(),
        cfg!(feature = "process")
    );
}

#[test]
fn transport_and_cache_errors_point_to_the_native_option() {
    let mut client = Hysteria2Client::new(Endpoint::new("127.0.0.1", 443), "fixture");
    client.quic_receive_window = Some(1024);
    let error = failure(Config::builder().outbound("hy", Outbound::Hysteria2(client)));
    assert_eq!(error.path, "$/outbounds/0/quic_receive_window");
    let cache = Cache {
        path: Default::default(),
        store_fakeip: false,
    };
    assert_eq!(failure(Config::builder().cache(cache)).path, "$/cache/path");
}
