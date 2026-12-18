use hickory_proto::{
    op::{Message, MessageType},
    rr::{RData, Record, rdata::A},
};
use hopium_core::{Config, Engine, Mode};
use serde_json::json;
use std::{
    net::{IpAddr, Ipv4Addr},
    sync::{
        Arc,
        atomic::{AtomicU8, Ordering},
    },
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, UdpSocket},
    time::timeout,
};

#[tokio::test]
async fn urltest_tries_the_next_address_from_its_selected_resolver() {
    let socks = Engine::start(Config::parse(r#"{"inbounds":[{"type":"socks"}]}"#).unwrap())
        .await
        .unwrap();
    for leaf in [
        json!({"type":"direct","tag":"leaf"}),
        json!({"type":"socks","tag":"leaf","server":"127.0.0.1",
            "server_port":socks.listeners()[0].1.port(),"network":"tcp"}),
    ] {
        let web = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = web.local_addr().unwrap().port();
        let dns = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let cfg = json!({
            "dns":{"servers":[{"type":"udp","tag":"test","server":"127.0.0.1",
                                 "server_port":dns.local_addr().unwrap().port()}]},
            "outbounds":[
                {"type":"urltest","tag":"auto","outbounds":["leaf"],
                 "url":format!("http://multi.test:{port}/health"),
                 "probe_domain_resolvers":{"leaf":{"server":"test","strategy":"ipv4_only"}}},
                leaf
            ]
        });
        let engine = Engine::start(Config::parse(&cfg.to_string()).unwrap())
            .await
            .unwrap();
        timeout(Duration::from_secs(8), async {
            let mut buf = [0; 1024];
            let (n, src) = dns.recv_from(&mut buf).await.unwrap();
            let mut answer = Message::from_vec(&buf[..n]).unwrap();
            let name = answer.query().unwrap().name().clone();
            assert_eq!(name.to_ascii(), "multi.test.");
            answer.set_message_type(MessageType::Response);
            for last in [2, 1] {
                answer.add_answer(Record::from_rdata(
                    name.clone(),
                    60,
                    RData::A(A(Ipv4Addr::new(127, 0, 0, last))),
                ));
            }
            dns.send_to(&answer.to_vec().unwrap(), src).await.unwrap();
            let (mut client, _) = web.accept().await.unwrap();
            let mut request = Vec::new();
            while !request.ends_with(b"\r\n\r\n") {
                assert!(request.len() < 2048);
                request.push(client.read_u8().await.unwrap());
            }
            let request = String::from_utf8(request).unwrap().to_ascii_lowercase();
            assert!(request.starts_with("head /health "));
            assert!(request.contains(&format!("host: multi.test:{port}\r\n")));
            client
                .write_all(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n")
                .await
                .unwrap();
            while !engine.probe_delays("auto").unwrap().contains_key("leaf") {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("second DNS address never received a successful probe");
        engine.shutdown().await;
    }
    socks.shutdown().await;
}

#[tokio::test]
async fn named_peer_and_dns_use_the_selected_bootstrap_and_refresh_expired_answers() {
    let bootstrap = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let transport = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let rp = bootstrap.local_addr().unwrap().port();
    let tp = transport.local_addr().unwrap().port();
    let last = Arc::new(AtomicU8::new(1));
    for (sock, base) in [(bootstrap, true), (transport, false)] {
        let last = last.clone();
        tokio::spawn(async move {
            let mut buf = [0; 512];
            loop {
                let (n, peer) = sock.recv_from(&mut buf).await.unwrap();
                let mut m = Message::from_vec(&buf[..n]).unwrap();
                let q = m.query().unwrap().name().clone();
                let ip = if base {
                    Ipv4Addr::LOCALHOST
                } else {
                    Ipv4Addr::new(192, 0, 2, last.load(Ordering::Acquire))
                };
                m.set_message_type(MessageType::Response)
                    .add_answer(Record::from_rdata(q, 1, RData::A(A(ip))));
                sock.send_to(&m.to_vec().unwrap(), peer).await.unwrap();
            }
        });
    }
    let peer =
        Engine::start(Config::parse(r#"{"inbounds":[{"type":"socks","tag":"in"}]}"#).unwrap())
            .await
            .unwrap();
    let cfg = json!({"dns":{"servers":[{"type":"udp","tag":"boot","server":"127.0.0.1","server_port":rp},
        {"type":"udp","tag":"data","server":"resolver.example.invalid","server_port":tp,"domain_resolver":"boot"}],
        "final":"data","direct_mode_server":"boot","strategy":"ipv4_only","optimistic":{"enabled":true,"timeout":"30s"}},
        "outbounds":[{"type":"socks","tag":"named","server":"peer.example.invalid","server_port":peer.listeners()[0].1.port(),"network":"tcp",
            "domain_resolver":{"server":"boot","strategy":"ipv4_only"}}]});
    let engine = Engine::start(Config::parse(&cfg.to_string()).unwrap())
        .await
        .unwrap();
    let echo = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = echo.local_addr().unwrap().port();
    tokio::spawn(async move {
        let (mut s, _) = echo.accept().await.unwrap();
        let (mut r, mut w) = s.split();
        tokio::io::copy(&mut r, &mut w).await.unwrap();
    });
    engine
        .probe("named", "127.0.0.1", port, b"named", b"named")
        .await
        .unwrap();
    let lookup = || engine.lookup("cache.example.invalid", Some("data"));
    assert_eq!(lookup().await.unwrap(), vec![IpAddr::from([192, 0, 2, 1])]);
    tokio::time::sleep(Duration::from_millis(1150)).await;
    last.store(2, Ordering::Release);
    assert_eq!(lookup().await.unwrap(), vec![IpAddr::from([192, 0, 2, 1])]);
    timeout(Duration::from_secs(3), async {
        while lookup().await.unwrap() != vec![IpAddr::from([192, 0, 2, 2])] {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
    engine.set_mode(Mode::Direct);
    assert_eq!(
        lookup().await.unwrap(),
        vec![IpAddr::from(Ipv4Addr::LOCALHOST)]
    );
    engine.shutdown().await;
    peer.shutdown().await;
}
#[test]
fn selector_chains_and_cycles_are_checked_with_and_without_dns() {
    let mut outbounds: Vec<_> = (0..1023)
        .map(|i| json!({"type":"selector","outbounds":[(i + 1).to_string()]}))
        .collect();
    outbounds.push(json!({"type":"direct"}));
    let mut config = json!({"outbounds":outbounds});
    for with_dns in [false, true] {
        if with_dns {
            config["dns"] = json!({"servers":[{"type":"local","tag":"local"}]});
        }
        config["outbounds"][1022]["outbounds"] = json!(["1023"]);
        Config::parse(&config.to_string()).unwrap();
        config["outbounds"][1022]["outbounds"] = json!(["1023", "0"]);
        let err = Config::parse(&config.to_string()).err().unwrap();
        assert_eq!(err.path, "$/outbounds/0/outbounds");
    }
}

#[test]
fn direct_mode_override_can_close_an_otherwise_acyclic_bootstrap_path() {
    let mut config = json!({
        "dns":{"servers":[
            {"type":"local","tag":"bootstrap"},
            {"type":"udp","tag":"named","server":"resolver.test","domain_resolver":"bootstrap"}
        ]}
    });
    Config::parse(&config.to_string()).unwrap();
    config["dns"]["direct_mode_server"] = json!("named");
    let err = Config::parse(&config.to_string()).err().unwrap();
    assert_eq!(err.path, "$/dns/servers/1");
    assert!(err.message.contains("cycle"));
}

#[test]
fn dns_transport_and_outbound_cycles_are_rejected_before_io() {
    let config = json!({"dns":{"servers":[{"type":"udp","tag":"resolver","server":"127.0.0.1","detour":"pool"}]},
        "outbounds":[{"type":"selector","tag":"pool","outbounds":["direct","recursive"]},{"type":"direct","tag":"direct"},
        {"type":"socks","tag":"recursive","network":"tcp","server":"loop.test","server_port":1080,"domain_resolver":"resolver"}]});
    let error = Config::parse(&config.to_string())
        .err()
        .unwrap()
        .to_string();
    assert!(error.contains("cycle") && error.contains("$/"));
    let bad = json!({"dns":{"servers":[{"type":"udp","server":"127.0.0.1"}],"disable_cache":true,"optimistic":{"enabled":true}}});
    assert!(Config::parse(&bad.to_string()).is_err());
}
