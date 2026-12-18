use super::*;
use crate::{process::Peer, sniff::Found};
use hickory_proto::{
    op::{Message, Query},
    rr::{Name, RData, RecordType},
};
use serde_json::{Value, json};
use std::{
    net::{IpAddr, Ipv4Addr},
    path::Path,
};

fn generated(legacy: bool, hy2: bool) -> Value {
    let source = match (legacy, hy2) {
        (true, true) => include_str!("../../tests/fixtures/profiles/legacy-hy2.json"),
        (true, false) => include_str!("../../tests/fixtures/profiles/legacy.json"),
        _ => include_str!("../../tests/fixtures/profiles/role.json"),
    };
    let mut profile: Value = serde_json::from_str(source).unwrap();
    // Keep the captured files intact. Only the copy submitted to the native
    // engine is migrated to the current TUN configuration.
    let tun = profile["inbounds"]
        .as_array_mut()
        .unwrap()
        .iter_mut()
        .find(|i| i["type"] == "tun")
        .unwrap();
    assert_eq!(
        tun.as_object_mut().unwrap().remove("stack"),
        Some(json!("system"))
    );
    if hy2 && !legacy {
        let transports: Vec<Value> =
            serde_json::from_str(include_str!("../../tests/fixtures/profiles/hysteria2.json"))
                .unwrap();
        for out in profile["outbounds"].as_array_mut().unwrap() {
            if let Some(hy) = transports.iter().find(|t| t["tag"] == out["tag"]) {
                *out = hy.clone();
            }
        }
    }
    profile
}
fn limited(value: &mut Value) {
    match value {
        Value::Array(values) => values.iter_mut().for_each(limited),
        Value::Object(obj) => {
            if obj.get("strategy") == Some(&json!("ipv4_only")) {
                obj.insert("strategy".into(), json!("prefer_ipv4"));
            }
            if obj.get("invert") == Some(&json!(true))
                && obj.get("ip_cidr") == Some(&json!(["0.0.0.0/0"]))
            {
                obj.insert("ip_cidr".into(), json!(["0.0.0.0/0", "::/0"]));
            }
            obj.values_mut().for_each(limited);
        }
        _ => {}
    }
}
fn windows_shape(profile: &mut Value) {
    let tun = profile["inbounds"][0].as_object_mut().unwrap();
    for key in [
        "auto_redirect",
        "iproute2_rule_index",
        "iproute2_table_index",
    ] {
        tun.remove(key);
    }
    tun.insert("dns_address".into(), json!("192.0.2.2"));
    if let Some(rule) = profile["dns"]["rules"]
        .as_array_mut()
        .unwrap()
        .iter_mut()
        .find(|r| r["server"] == "dns-fakeip-1")
    {
        *rule = json!({"type":"logical","mode":"and","rules":[{"query_type":["A"]},{"domain":["dns.msftncsi.com"],"invert":true}],"action":"route","server":"dns-fakeip-1"});
    }
}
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
async fn generated_profiles_select_dns_exit_and_mode_with_both_ip_strategies() {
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
                let mut input = generated(legacy, hy2);
                if cfg!(windows) {
                    windows_shape(&mut input);
                }
                if ipv6 {
                    limited(&mut input);
                }
                let vpn_name = input["route"]["rules"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .find(|r| r["outbound"] == "out-selector-1" && r.get("domain_suffix").is_some())
                    .unwrap()["domain_suffix"][0]
                    .as_str()
                    .unwrap()
                    .to_owned();
                let direct_name = input["route"]["rules"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .find(|r| r["outbound"] == "out-direct-1" && r.get("domain_suffix").is_some())
                    .unwrap()["domain_suffix"][0]
                    .as_str()
                    .unwrap()
                    .to_owned();
                // Replace one anonymized executable name with the real local test PID's
                // image name. All routing fields, groups and rule order remain intact.
                let contents = input
                    .to_string()
                    .replace("\"example-app-1\"", &serde_json::to_string(app).unwrap());
                let engine = admission_engine(Config::parse_at(&contents, dir.path()).unwrap());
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
