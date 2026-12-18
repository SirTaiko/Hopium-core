use hopium_core::{Config, Engine};
use serde_json::{Value, json};
use std::{io, net::SocketAddr, path::Path, time::Duration};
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
fn inbound() -> Value {
    json!([{"type":"socks","tag":"app","listen":"127.0.0.1","listen_port":0}])
}
fn rule_config(extra: Value) -> Config {
    Config::parse(&json!({"inbounds":inbound(),"outbounds":[{"type":"block","tag":"deny"},{"type":"direct","tag":"allow"}],"route":{"rules":extra,"final":"deny"}}).to_string()).unwrap()
}
#[tokio::test]
async fn sniff_at_matching_action_replays_all_http_bytes_and_respects_rule_order() {
    timeout(Duration::from_secs(8),async{
    let target=echo().await;let cfg=rule_config(json!([
        {"action":"sniff","sniffer":["dns"]},
        {"type":"logical","mode":"and","rules":[{"domain_regex":".","invert":true},{"clash_mode":"Rule"}],"action":"sniff","sniffer":["tls","http"],"timeout":"300ms"},
        {"type":"logical","mode":"and","rules":[{"protocol":"http"},{"domain_regex":"^allowed[.]example[.]invalid$"}],"outbound":"allow"}
    ]));let engine=Engine::start(cfg).await.unwrap();let proxy=engine.listeners()[0].1;
    exchange(connect(proxy,target).await.unwrap(),b"GET / HTTP/1.1\r\nHost: allowed.example.invalid\r\n\r\n").await.unwrap();
    let denied=exchange(connect(proxy,target).await.unwrap(),b"GET / HTTP/1.1\r\nHost: other.example.invalid\r\n\r\n").await;
    assert!(denied.is_err());engine.shutdown().await;
 }).await.unwrap();
}
#[test]
fn invalid_explicit_ports_are_not_replaced_by_url_defaults() {
    for port in ["0", "65536", "abc", ""] {
        let url = format!("http://127.0.0.1:{port}/probe");
        let group = json!({"outbounds":[
            {"type":"urltest","tag":"auto","outbounds":["leaf"],"url":url},
            {"type":"direct","tag":"leaf"}
        ]});
        let remote = json!({"route":{"rule_set":[
            {"type":"remote","format":"binary","url":url,"tag":"test"}
        ]}});
        for (cfg, path) in [
            (group, "$/outbounds/0/url"),
            (remote, "$/route/rule_set/0/url"),
        ] {
            let err = Config::parse(&cfg.to_string())
                .err()
                .unwrap_or_else(|| panic!("accepted {url} at {path}"));
            assert_eq!(err.path, path);
        }
    }
}

#[tokio::test]
async fn http_proxy_preserves_query_without_an_explicit_path() -> io::Result<()> {
    let origin = TcpListener::bind("127.0.0.1:0").await?;
    let engine = Engine::start(Config::parse(r#"{"inbounds":[{"type":"http"}]}"#).unwrap()).await?;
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
    let cfg = json!({"outbounds":[
        {"type":"urltest","tag":"auto","outbounds":["leaf"],"url":format!("http://{}?test=1",origin.local_addr()?)},
        {"type":"direct","tag":"leaf"}
    ]});
    let engine = Engine::start(Config::parse(&cfg.to_string()).unwrap()).await?;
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
    let cfg = json!({"route":{"rule_set":[
        {"type":"remote","format":"binary","url":format!("http://{}?geo=1",origin.local_addr()?),"tag":"geo"}
    ]}});
    let worker = async {
        let (mut peer, _) = origin.accept().await?;
        expect_get(&mut peer, "/?geo=1").await;
        send_body(peer, include_bytes!("fixtures/geoip-test.srs")).await;
        Ok::<_, io::Error>(())
    };
    let run = Engine::start(Config::parse(&cfg.to_string()).unwrap());
    let (engine, ()) = timeout(Duration::from_secs(3), async {
        tokio::try_join!(run, worker)
    })
    .await??;
    engine.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn http_proxy_rejects_bad_ports_before_routing() -> io::Result<()> {
    let cfg =
        Config::parse(r#"{"inbounds":[{"type":"http"}],"outbounds":[{"type":"block"}]}"#).unwrap();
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
    let cfg = rule_config(json!([
        {"action":"sniff","sniffer":"http"},
        {"domain":"EXACT.test.","domain_suffix":["Zone.test.", ".sub.test."],"outbound":"allow"}
    ]));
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
    let cfg = json!({"route":{"rule_set":[{"type":"local","format":"binary","tag":"seed","path":"seed.srs"}],"rules":[{"rule_set":"seed","outbound":"direct"}]}});
    for bytes in [
        &b"wrong"[..],
        &valid[..valid.len() - 1],
        &[valid.as_slice(), &[0]].concat(),
    ] {
        std::fs::write(&path, bytes).unwrap();
        assert_eq!(
            Config::parse_at(&cfg.to_string(), dir.path())
                .err()
                .unwrap()
                .path,
            "$/route/rule_set/0/path"
        );
    }
    std::fs::write(&path, valid).unwrap();
    Config::parse_at(&cfg.to_string(), dir.path()).unwrap();
    let mut bad = cfg;
    bad["route"]["rules"][0]["rule_set"] = json!("absent");
    assert_eq!(
        Config::parse_at(&bad.to_string(), dir.path())
            .err()
            .unwrap()
            .path,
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
    timeout(Duration::from_secs(15),async{
    let dir=tempfile::tempdir().unwrap();let seed=include_bytes!("fixtures/geoip-test.srs");std::fs::write(dir.path().join("initial.srs"),seed).unwrap();
    let updates=TcpListener::bind("127.0.0.1:0").await.unwrap();let fetch_port=updates.local_addr().unwrap().port();let target=echo().await;
    let (release,wait)=oneshot::channel();let peer=tokio::spawn(async move{let s=fetch_request(&updates).await;wait.await.unwrap();send_body(s,include_bytes!("fixtures/geoip-refresh.srs")).await;send_body(fetch_request(&updates).await,b"broken update").await;});
    let base=json!({"inbounds":inbound(),"experimental":{"cache_file":{"enabled":true,"path":"cache.db"}},"outbounds":[{"type":"block","tag":"deny"},{"type":"direct","tag":"allow"},{"type":"socks","network":"tcp","tag":"fetch","server":"127.0.0.1","server_port":fetch_port}],
        "route":{"final":"deny","rule_set":[{"type":"remote","format":"binary","tag":"geo","url":"http://updates.example.invalid/ip.srs","initial_path":"initial.srs","http_client":{"detour":"fetch"},"update_interval":"1s"}],"rules":[{"rule_set":"geo","outbound":"allow"}]}});
    let parse=|value:&Value,root:&Path|Config::parse_at(&value.to_string(),root).unwrap();let engine=Engine::start(parse(&base,dir.path())).await.unwrap();let proxy=engine.listeners()[0].1;
    assert!(connect(proxy,target).await.is_err());release.send(()).unwrap();
    loop{if let Ok(socket)=connect(proxy,target).await{exchange(socket,b"updated").await.unwrap();break;}tokio::time::sleep(Duration::from_millis(15)).await;}
    peer.await.unwrap();exchange(connect(proxy,target).await.unwrap(),b"retained").await.unwrap();engine.shutdown().await;
    let mut offline=base;offline["outbounds"][2]=json!({"type":"block","tag":"fetch"});
    let restarted=Engine::start(parse(&offline,dir.path())).await.unwrap();exchange(connect(restarted.listeners()[0].1,target).await.unwrap(),b"cache").await.unwrap();restarted.shutdown().await;
    assert_eq!(std::fs::read(dir.path().join("initial.srs")).unwrap(),seed);assert!(!dir.path().join("cache.db").exists());
 }).await.unwrap();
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
        let base = json!({"outbounds": [
            {"type": "direct", "tag": "old"},
            {"type": "block", "tag": "denied"},
            {"type": "selector", "tag": "choose", "outbounds": ["denied", "old"]}
        ]});
        let engine = Engine::start(Config::parse(&base.to_string()).unwrap()).await.unwrap();
        engine.select("choose", "old").unwrap();
        let mut next = base;
        next["outbounds"][2]["outbounds"] = json!(["denied"]);
        next["route"] = json!({"rule_set": [{
            "tag": "new", "type": "remote", "format": "binary",
            "url": format!("http://127.0.0.1:{port}/geo.srs"), "http_client": {"detour": "choose"}
        }]});
        let apply = engine.apply_revision(Config::parse(&next.to_string()).unwrap(), Some(1));
        tokio::select! {
            result = apply => assert_eq!(result.unwrap_err().kind(), io::ErrorKind::PermissionDenied),
            remote = server.accept() => panic!("removed direct outbound opened a socket: {}", remote.is_ok()),
        }
        assert_eq!(engine.status().revision, 1);

        // The inverse transition must be able to fetch via the new member even
        // when the previous member's tag still exists as a blocked outbound.
        next["outbounds"][0]["type"] = json!("block");
        next["outbounds"].as_array_mut().unwrap().push(json!({"tag": "permitted", "type": "direct"}));
        next["outbounds"][2]["outbounds"] = json!(["permitted"]);
        let http = tokio::spawn(async move {
            let (mut client, _) = server.accept().await.unwrap();
            expect_get(&mut client, "/geo.srs").await;
            send_body(client, include_bytes!("fixtures/geoip-test.srs")).await;
        });
        let accepted = engine.apply_revision(Config::parse(&next.to_string()).unwrap(), Some(1)).await.unwrap();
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
        std::fs::write(dir.path().join("seed.srs"), include_bytes!("fixtures/geoip-test.srs")).unwrap();
        let mut cfg = json!({
            "inbounds":inbound(),
            "outbounds":[{"type":"block","tag":"deny"},{"type":"direct","tag":"allow"}],
            "route":{"rule_set":[
                {"tag":"shared","type":"remote","format":"binary","url":format!("{base}/shared"),"initial_path":"seed.srs"}
            ],"rules":[{"rule_set":"shared","outbound":"allow"}],"final":"deny"}
        });
        let parse = |value: &Value| Config::parse_at(&value.to_string(), dir.path()).unwrap();
        let engine = Engine::start(parse(&cfg)).await.unwrap();
        let proxy = engine.listeners()[0].1;
        let target = echo().await;
        let (mut current, _) = listener.accept().await.unwrap();
        expect_get(&mut current, "/shared").await;
        assert!(connect(proxy, target).await.is_err());

        cfg["route"]["rule_set"].as_array_mut().unwrap().push(json!({
            "tag":"extra","type":"remote","format":"binary","url":format!("{base}/extra")
        }));
        let apply = engine.apply_revision(parse(&cfg), Some(1));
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
        let client = connect(proxy, target).await.expect("reload rolled back the live rule set");
        exchange(client, b"retained").await.unwrap();
        engine.shutdown().await;
    }).await.unwrap();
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
                assert_eq!(pending.read(&mut one).await.unwrap(), 0, "stale HTTP exchange remained open");
            });
            let base = json!({
                "experimental": {"cache_file": {"enabled": true, "path": "cache.db"}},
                "outbounds": [
                    {"type": "direct", "tag": "plain"}, {"type": "block", "tag": "denied"},
                    {"type": "selector", "tag": "choose", "outbounds": ["plain", "denied"]}
                ]
            });
            let parse = |cfg: &Value| Config::parse_at(&cfg.to_string(), root.path()).unwrap();
            let engine = Arc::new(Engine::start(parse(&base)).await.unwrap());
            let mut next = base.clone();
            let specs = ["first", "pending"].map(|name| json!({
                "type": "remote", "tag": name, "format": "binary",
                "url": format!("http://127.0.0.1:{port}/{name}"), "http_client": {"detour": "choose"}
            }));
            next["route"] = json!({"rule_set": specs});
            let cfg = parse(&next);
            let applying = engine.clone();
            let worker = tokio::spawn(async move { applying.apply_revision(cfg, Some(1)).await });
            waiting.await.unwrap();
            let cache_count = || std::fs::read_dir(root.path()).unwrap()
                .filter_map(Result::ok)
                .filter(|e| e.file_name().to_string_lossy().contains(".hopium-srs-"))
                .count();
            assert_eq!(cache_count(), 0, "first SRS persisted before revision acknowledgement");
            match change {
                "revision" => assert_eq!(engine.apply_revision(parse(&base), Some(1)).await.unwrap(), Apply::Applied(2)),
                "mode" => engine.set_mode(Mode::Direct),
                _ => engine.select("choose", "denied").unwrap(),
            }
            assert!(worker.await.unwrap().is_err());
            peer.await.unwrap();
            assert_eq!(engine.status().revision, if change == "revision" { 2 } else { 1 });
            assert_eq!(cache_count(), 0);
            assert_eq!(std::fs::read_dir(root.path()).unwrap().count(), 0, "cancelled temporary files remained");
            engine.shutdown().await;
        }).await.unwrap();
    }
}
