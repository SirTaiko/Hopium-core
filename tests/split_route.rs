use hopium_core::options::*;
use hopium_core::{Config, Engine};
use std::{io, net::SocketAddr, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::oneshot,
    time::timeout,
};

async fn connect(proxy: SocketAddr, dst: SocketAddr) -> io::Result<TcpStream> {
    let mut socket = TcpStream::connect(proxy).await?;
    socket.write_all(&[5, 1, 0]).await?;
    let mut choice = [0; 2];
    socket.read_exact(&mut choice).await?;
    assert_eq!(choice, [5, 0]);
    let std::net::IpAddr::V4(ip) = dst.ip() else {
        panic!()
    };
    let mut msg = vec![5, 1, 0, 1];
    msg.extend(ip.octets());
    msg.extend(dst.port().to_be_bytes());
    socket.write_all(&msg).await?;
    let mut reply = [0; 10];
    socket.read_exact(&mut reply).await?;
    if reply[1] != 0 {
        return Err(io::Error::other("connection refused by proxy"));
    }
    Ok(socket)
}
async fn echo() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            tokio::spawn(async move {
                let (mut r, mut w) = stream.split();
                let _ = tokio::io::copy(&mut r, &mut w).await;
            });
        }
    });
    addr
}
async fn exchange(mut socket: TcpStream, data: &[u8]) -> io::Result<()> {
    socket.write_all(data).await?;
    let mut reply = vec![0; data.len()];
    socket.read_exact(&mut reply).await?;
    assert_eq!(reply, data);
    Ok(())
}
fn proxy() -> ConfigBuilder {
    Config::builder()
        .inbound("app", Inbound::socks(([127, 0, 0, 1], 0)))
        .outbound("deny", Outbound::Block)
        .outbound("allow", Outbound::direct())
}
fn rule_config(rules: Vec<Rule>) -> Config {
    proxy()
        .routing(Routing {
            rules,
            default: "deny".into(),
            ..Default::default()
        })
        .build()
        .unwrap()
}
fn group_config(url: String) -> ConfigBuilder {
    Config::builder()
        .outbound(
            "auto",
            Outbound::UrlTest(UrlTest {
                members: vec!["leaf".into()],
                url,
                ..Default::default()
            }),
        )
        .outbound("leaf", Outbound::direct())
}
fn remote(tag: &str, url: String, detour: Option<&str>) -> RuleSet {
    RuleSet::Remote {
        tag: tag.into(),
        url,
        detour: detour.map(str::to_owned),
        initial_path: None,
        update_interval: Duration::ZERO,
    }
}
fn set_rule(name: &str, outbound: &str) -> Rule {
    Rule::new(
        Traffic {
            rule_sets: vec![name.into()],
            ..Default::default()
        },
        Action::Route(outbound.into()),
    )
}
fn select(members: &[&str]) -> Outbound {
    Outbound::Selector(Selector {
        members: members.iter().map(|s| s.to_string()).collect(),
        ..Default::default()
    })
}
fn sniff(protocols: Vec<Protocol>) -> Action {
    Action::Sniff {
        protocols,
        timeout: Duration::from_millis(300),
    }
}
#[tokio::test]
async fn sniff_at_matching_action_replays_all_http_bytes_and_respects_rule_order() {
    timeout(Duration::from_secs(8), async {
        let target = echo().await;
        let regex = |expr: &str| {
            Condition::Match(Traffic {
                domain_regex: vec![expr.into()],
                ..Default::default()
            })
        };
        let cfg = rule_config(vec![
            Rule::new(Traffic::default(), sniff(vec![Protocol::Dns])),
            Rule::new(
                Condition::All(vec![
                    !regex("."),
                    Condition::Match(Traffic {
                        mode: Some(hopium_core::Mode::Rule),
                        ..Default::default()
                    }),
                ]),
                sniff(vec![Protocol::Tls, Protocol::Http]),
            ),
            Rule::new(
                Condition::All(vec![
                    Condition::Match(Traffic {
                        protocols: vec![Protocol::Http],
                        ..Default::default()
                    }),
                    regex("^allowed[.]example[.]invalid$"),
                ]),
                Action::Route("allow".into()),
            ),
        ]);
        let engine = Engine::start(cfg).await.unwrap();
        let proxy = engine.listeners()[0].1;
        exchange(
            connect(proxy, target).await.unwrap(),
            b"GET / HTTP/1.1\r\nHost: allowed.example.invalid\r\n\r\n",
        )
        .await
        .unwrap();
        let denied = exchange(
            connect(proxy, target).await.unwrap(),
            b"GET / HTTP/1.1\r\nHost: other.example.invalid\r\n\r\n",
        )
        .await;
        assert!(denied.is_err());
        engine.shutdown().await;
    })
    .await
    .unwrap();
}
#[test]
fn invalid_explicit_ports_are_not_replaced_by_url_defaults() {
    for port in ["0", "65536", "abc", ""] {
        let url = format!("http://127.0.0.1:{port}/probe");
        let group = group_config(url.clone());
        let remote = Config::builder().routing(Routing {
            rule_sets: vec![remote("test", url.clone(), None)],
            ..Default::default()
        });
        for (cfg, path) in [
            (group, "$/outbounds/0/url"),
            (remote, "$/route/rule_set/0/url"),
        ] {
            let err = cfg
                .build()
                .err()
                .unwrap_or_else(|| panic!("accepted {url} at {path}"));
            assert_eq!(err.path, path);
        }
    }
}

#[tokio::test]
async fn http_proxy_preserves_query_without_an_explicit_path() -> io::Result<()> {
    let origin = TcpListener::bind("127.0.0.1:0").await?;
    let engine = Engine::start(
        Config::builder()
            .inbound("local", Inbound::http(([127, 0, 0, 1], 0)))
            .build()
            .unwrap(),
    )
    .await?;
    let address = origin.local_addr()?;
    timeout(Duration::from_secs(3), async {
        let mut client = TcpStream::connect(engine.listeners()[0].1).await?;
        let request = format!(
            "GET http://{address}?a=%2F&b= HTTP/1.1\r\nHost: {address}\r\nConnection: close\r\n\r\n"
        );
        client.write_all(request.as_bytes()).await?;
        let (mut peer, _) = origin.accept().await?;
        expect_get(&mut peer, "/?a=%2F&b=").await;
        send_body(peer, b"success").await;
        let mut response = Vec::new();
        client.read_to_end(&mut response).await?;
        assert!(response.starts_with(b"HTTP/1.1 200 "));
        assert!(response.ends_with(b"\r\n\r\nsuccess"));
        Ok::<_, io::Error>(())
    })
    .await??;
    engine.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn urltest_preserves_query_without_an_explicit_path() -> io::Result<()> {
    let origin = TcpListener::bind("127.0.0.1:0").await?;
    let cfg = group_config(format!("http://{}?test=1", origin.local_addr()?));
    let engine = Engine::start(cfg.build().unwrap()).await?;
    timeout(Duration::from_secs(3), async {
        let (mut peer, _) = origin.accept().await?;
        let mut header = Vec::new();
        while !header.ends_with(b"\r\n\r\n") {
            assert!(header.len() < 2048);
            header.push(peer.read_u8().await?);
        }
        assert!(header.starts_with(b"HEAD /?test=1 HTTP/1.1\r\n"));
        peer.write_all(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n")
            .await?;
        while !engine.probe_delays("auto").unwrap().contains_key("leaf") {
            tokio::task::yield_now().await;
        }
        Ok::<_, io::Error>(())
    })
    .await??;
    engine.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn remote_srs_preserves_query_without_an_explicit_path() -> io::Result<()> {
    let origin = TcpListener::bind("127.0.0.1:0").await?;
    let cfg = Config::builder().routing(Routing {
        rule_sets: vec![remote(
            "geo",
            format!("http://{}?geo=1", origin.local_addr()?),
            None,
        )],
        ..Default::default()
    });
    let worker = async {
        let (mut peer, _) = origin.accept().await?;
        expect_get(&mut peer, "/?geo=1").await;
        send_body(peer, include_bytes!("fixtures/geoip-test.srs")).await;
        Ok::<_, io::Error>(())
    };
    let run = Engine::start(cfg.build().unwrap());
    let (engine, ()) = timeout(Duration::from_secs(3), async {
        tokio::try_join!(run, worker)
    })
    .await??;
    engine.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn http_proxy_rejects_bad_ports_before_routing() -> io::Result<()> {
    let cfg = Config::builder()
        .inbound("local", Inbound::http(([127, 0, 0, 1], 0)))
        .outbound("deny", Outbound::Block)
        .build()
        .unwrap();
    let engine = Engine::start(cfg).await?;
    for (authority, status) in [
        ("example.test:65536", 400),
        ("example.test:abc", 400),
        ("[::1]:0", 400),
        ("example.test", 403),
        ("[::1]", 403),
        ("[::1]:8080", 403),
    ] {
        let mut client = TcpStream::connect(engine.listeners()[0].1).await?;
        let req = format!(
            "GET http://{authority}/ HTTP/1.1\r\nHost: {authority}\r\nConnection: close\r\n\r\n"
        );
        client.write_all(req.as_bytes()).await?;
        let mut reply = [0; 12];
        timeout(Duration::from_secs(2), client.read_exact(&mut reply)).await??;
        assert_eq!(
            &reply,
            format!("HTTP/1.1 {status}").as_bytes(),
            "{authority}"
        );
    }
    engine.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn route_matches_absolute_domain_names_and_label_boundaries() -> io::Result<()> {
    let target = echo().await;
    let cfg = rule_config(vec![
        Rule::new(Traffic::default(), sniff(vec![Protocol::Http])),
        Rule::new(
            Traffic {
                domains: vec!["EXACT.test.".into()],
                domain_suffixes: vec!["Zone.test.".into(), ".sub.test.".into()],
                ..Default::default()
            },
            Action::Route("allow".into()),
        ),
    ]);
    let engine = Engine::start(cfg).await?;
    let proxy = engine.listeners()[0].1;
    for (name, allow) in [
        ("exact.Test", true),
        ("EXACT.test.", true),
        ("zone.test", true),
        ("www.zone.test.", true),
        ("nozone.test", false),
        ("sub.test", false),
        ("www.sub.test", true),
    ] {
        let request = format!("GET / HTTP/1.1\r\nHost: {name}\r\n\r\n");
        let client = connect(proxy, target).await?;
        let result = timeout(Duration::from_secs(2), exchange(client, request.as_bytes())).await?;
        assert_eq!(result.is_ok(), allow, "{name}");
    }
    engine.shutdown().await;
    Ok(())
}

#[test]
fn invalid_srs_and_references_are_rejected_offline() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("seed.srs");
    let valid = include_bytes!("fixtures/geoip-test.srs");
    let cfg = Config::builder().routing(Routing {
        rule_sets: vec![RuleSet::Local {
            tag: "seed".into(),
            path: "seed.srs".into(),
        }],
        rules: vec![set_rule("seed", "direct")],
        ..Default::default()
    });
    for bytes in [
        &b"wrong"[..],
        &valid[..valid.len() - 1],
        &[valid.as_slice(), &[0]].concat(),
    ] {
        std::fs::write(&path, bytes).unwrap();
        assert_eq!(
            cfg.clone().build_at(dir.path()).err().unwrap().path,
            "$/route/rule_set/0/path"
        );
    }
    std::fs::write(&path, valid).unwrap();
    cfg.clone().build_at(dir.path()).unwrap();
    let mut bad = cfg;
    bad.routing.rules[0] = set_rule("absent", "direct");
    assert_eq!(
        bad.build_at(dir.path()).err().unwrap().path,
        "$/route/rules/0/rule_set/0"
    );
}
async fn fetch_request(listener: &TcpListener) -> TcpStream {
    let (mut socket, _) = listener.accept().await.unwrap();
    let mut greeting = [0; 3];
    socket.read_exact(&mut greeting).await.unwrap();
    assert_eq!(greeting, [5, 1, 0]);
    socket.write_all(&[5, 0]).await.unwrap();
    let mut req = [0; 5];
    socket.read_exact(&mut req).await.unwrap();
    assert_eq!(&req[..4], &[5, 1, 0, 3]);
    let mut hostname = vec![0; req[4] as usize];
    socket.read_exact(&mut hostname).await.unwrap();
    assert_eq!(hostname, b"updates.example.invalid");
    assert_eq!(socket.read_u16().await.unwrap(), 80);
    socket
        .write_all(&[5, 0, 0, 1, 127, 0, 0, 1, 0, 0])
        .await
        .unwrap();
    let mut request = Vec::new();
    while !request.ends_with(b"\r\n\r\n") {
        assert!(request.len() < 4096);
        request.push(socket.read_u8().await.unwrap());
    }
    assert!(request.starts_with(b"GET /ip.srs HTTP/1.1"));
    socket
}
async fn send_body(mut socket: TcpStream, bytes: &[u8]) {
    socket
        .write_all(
            format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                bytes.len()
            )
            .as_bytes(),
        )
        .await
        .unwrap();
    socket.write_all(bytes).await.unwrap();
}
#[tokio::test]
async fn remote_srs_uses_its_detour_and_keeps_last_verified_data_across_restarts() {
    timeout(Duration::from_secs(15), async {
        let dir = tempfile::tempdir().unwrap();
        let seed = include_bytes!("fixtures/geoip-test.srs");
        std::fs::write(dir.path().join("initial.srs"), seed).unwrap();
        let updates = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let fetch_port = updates.local_addr().unwrap().port();
        let target = echo().await;
        let (release, wait) = oneshot::channel();
        let peer = tokio::spawn(async move {
            let s = fetch_request(&updates).await;
            wait.await.unwrap();
            send_body(s, include_bytes!("fixtures/geoip-refresh.srs")).await;
            send_body(fetch_request(&updates).await, b"broken update").await;
        });
        let base = proxy()
            .cache(Cache {
                path: "cache.db".into(),
                store_fakeip: false,
            })
            .outbound(
                "fetch",
                Outbound::socks(Endpoint::new("127.0.0.1", fetch_port)),
            )
            .routing(Routing {
                default: "deny".into(),
                rule_sets: vec![RuleSet::Remote {
                    tag: "geo".into(),
                    url: "http://updates.example.invalid/ip.srs".into(),
                    initial_path: Some("initial.srs".into()),
                    detour: Some("fetch".into()),
                    update_interval: Duration::from_secs(1),
                }],
                rules: vec![set_rule("geo", "allow")],
                ..Default::default()
            });
        let engine = Engine::start(base.clone().build_at(dir.path()).unwrap())
            .await
            .unwrap();
        let proxy = engine.listeners()[0].1;
        assert!(connect(proxy, target).await.is_err());
        release.send(()).unwrap();
        loop {
            if let Ok(socket) = connect(proxy, target).await {
                exchange(socket, b"updated").await.unwrap();
                break;
            }
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
        peer.await.unwrap();
        exchange(connect(proxy, target).await.unwrap(), b"retained")
            .await
            .unwrap();
        engine.shutdown().await;
        let mut offline = base;
        offline.outbounds[2].1 = Outbound::Block;
        let restarted = Engine::start(offline.build_at(dir.path()).unwrap())
            .await
            .unwrap();
        exchange(
            connect(restarted.listeners()[0].1, target).await.unwrap(),
            b"cache",
        )
        .await
        .unwrap();
        restarted.shutdown().await;
        assert_eq!(std::fs::read(dir.path().join("initial.srs")).unwrap(), seed);
        assert!(!dir.path().join("cache.db").exists());
    })
    .await
    .unwrap();
}

async fn expect_get(stream: &mut TcpStream, path: &str) {
    let mut header = Vec::new();
    while !header.ends_with(b"\r\n\r\n") {
        assert!(header.len() < 16_384);
        header.push(stream.read_u8().await.unwrap());
    }
    assert!(header.starts_with(format!("GET {path} ").as_bytes()));
}

#[tokio::test]
async fn new_rule_set_cannot_use_an_old_selector_member() {
    timeout(Duration::from_secs(8), async {
        let server = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = server.local_addr().unwrap().port();
        let base = Config::builder().outbound("old",Outbound::direct()).outbound("denied",Outbound::Block)
            .outbound("choose",select(&["denied","old"]));
        let engine = Engine::start(base.clone().build().unwrap()).await.unwrap();
        engine.select("choose", "old").unwrap();
        let mut next = base;
        next.outbounds[2].1 = select(&["denied"]);
        next.routing.rule_sets.push(remote("new",format!("http://127.0.0.1:{port}/geo.srs"),Some("choose")));
        let apply = engine.apply_revision(next.clone().build().unwrap(), Some(1));
        tokio::select! {
            result = apply => assert_eq!(result.unwrap_err().kind(), io::ErrorKind::PermissionDenied),
            remote = server.accept() => panic!("removed direct outbound opened a socket: {}", remote.is_ok()),
        }
        assert_eq!(engine.status().revision, 1);

        // The inverse transition must be able to fetch via the new member even
        // when the previous member's tag still exists as a blocked outbound.
        next.outbounds[0].1 = Outbound::Block;
        next = next.outbound("permitted",Outbound::direct());
        next.outbounds[2].1 = select(&["permitted"]);
        let http = tokio::spawn(async move {
            let (mut client, _) = server.accept().await.unwrap();
            expect_get(&mut client, "/geo.srs").await;
            send_body(client, include_bytes!("fixtures/geoip-test.srs")).await;
        });
        let accepted = engine.apply_revision(next.clone().build().unwrap(), Some(1)).await.unwrap();
        assert_eq!(accepted, hopium_core::Apply::Applied(2));
        http.await.unwrap();
        engine.shutdown().await;
    }).await.unwrap();
}

#[tokio::test]
async fn reload_keeps_an_update_that_finished_during_another_set_download() {
    timeout(Duration::from_secs(8), async {
        let dir = tempfile::tempdir().unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        std::fs::write(
            dir.path().join("seed.srs"),
            include_bytes!("fixtures/geoip-test.srs"),
        )
        .unwrap();
        let mut cfg = proxy().routing(Routing {
            default: "deny".into(),
            rule_sets: vec![RuleSet::Remote {
                tag: "shared".into(),
                url: format!("{base}/shared"),
                initial_path: Some("seed.srs".into()),
                update_interval: Duration::ZERO,
                detour: None,
            }],
            rules: vec![set_rule("shared", "allow")],
            ..Default::default()
        });
        let engine = Engine::start(cfg.clone().build_at(dir.path()).unwrap())
            .await
            .unwrap();
        let proxy = engine.listeners()[0].1;
        let target = echo().await;
        let (mut current, _) = listener.accept().await.unwrap();
        expect_get(&mut current, "/shared").await;
        assert!(connect(proxy, target).await.is_err());

        cfg.routing
            .rule_sets
            .push(remote("extra", format!("{base}/extra"), None));
        let apply = engine.apply_revision(cfg.build_at(dir.path()).unwrap(), Some(1));
        let downloads = async {
            let (mut extra, _) = listener.accept().await.unwrap();
            expect_get(&mut extra, "/extra").await;
            // The new snapshot is waiting for /extra. Refresh the old one.
            send_body(current, include_bytes!("fixtures/geoip-refresh.srs")).await;
            loop {
                if let Ok(client) = connect(proxy, target).await {
                    exchange(client, b"current").await.unwrap();
                    break;
                }
                tokio::task::yield_now().await;
            }
            send_body(extra, include_bytes!("fixtures/geoip-test.srs")).await;
        };
        let (result, ()) = tokio::join!(apply, downloads);
        assert_eq!(result.unwrap(), hopium_core::Apply::Applied(2));
        let client = connect(proxy, target)
            .await
            .expect("reload rolled back the live rule set");
        exchange(client, b"retained").await.unwrap();
        engine.shutdown().await;
    })
    .await
    .unwrap();
}

/// The first set finishes downloading while the second response remains open.
/// No authoritative cache may appear until the entire revision is accepted.
#[tokio::test]
async fn superseded_rule_set_preparations_cancel_io_and_leave_no_cache() {
    use hopium_core::{Apply, Mode};
    use std::sync::Arc;
    for change in ["revision", "selector", "mode"] {
        timeout(Duration::from_secs(8), async {
            let root = tempfile::tempdir().unwrap();
            let server = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let port = server.local_addr().unwrap().port();
            let (started, waiting) = oneshot::channel();
            let peer = tokio::spawn(async move {
                let (mut first, _) = server.accept().await.unwrap();
                expect_get(&mut first, "/first").await;
                send_body(first, include_bytes!("fixtures/geoip-test.srs")).await;
                let (mut pending, _) = server.accept().await.unwrap();
                expect_get(&mut pending, "/pending").await;
                started.send(()).unwrap();
                let mut one = [0];
                assert_eq!(
                    pending.read(&mut one).await.unwrap(),
                    0,
                    "stale HTTP exchange remained open"
                );
            });
            let base = Config::builder()
                .cache(Cache {
                    path: "cache.db".into(),
                    store_fakeip: false,
                })
                .outbound("plain", Outbound::direct())
                .outbound("denied", Outbound::Block)
                .outbound("choose", select(&["plain", "denied"]));
            let engine = Arc::new(
                Engine::start(base.clone().build_at(root.path()).unwrap())
                    .await
                    .unwrap(),
            );
            let mut next = base.clone();
            next.routing.rule_sets = ["first", "pending"]
                .map(|name| {
                    remote(
                        name,
                        format!("http://127.0.0.1:{port}/{name}"),
                        Some("choose"),
                    )
                })
                .into();
            let cfg = next.build_at(root.path()).unwrap();
            let applying = engine.clone();
            let worker = tokio::spawn(async move { applying.apply_revision(cfg, Some(1)).await });
            waiting.await.unwrap();
            let cache_count = || {
                std::fs::read_dir(root.path())
                    .unwrap()
                    .filter_map(Result::ok)
                    .filter(|e| e.file_name().to_string_lossy().contains(".hopium-srs-"))
                    .count()
            };
            assert_eq!(
                cache_count(),
                0,
                "first SRS persisted before revision acknowledgement"
            );
            match change {
                "revision" => assert_eq!(
                    engine
                        .apply_revision(base.build_at(root.path()).unwrap(), Some(1))
                        .await
                        .unwrap(),
                    Apply::Applied(2)
                ),
                "mode" => engine.set_mode(Mode::Direct),
                _ => engine.select("choose", "denied").unwrap(),
            }
            assert!(worker.await.unwrap().is_err());
            peer.await.unwrap();
            assert_eq!(
                engine.status().revision,
                if change == "revision" { 2 } else { 1 }
            );
            assert_eq!(cache_count(), 0);
            assert_eq!(
                std::fs::read_dir(root.path()).unwrap().count(),
                0,
                "cancelled temporary files remained"
            );
            engine.shutdown().await;
        })
        .await
        .unwrap();
    }
}
