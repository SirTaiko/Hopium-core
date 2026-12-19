//! Runs a real independent sing-box loopback DNS service with a synthetic record.
use hopium_core::{
    Config, Engine,
    options::{Dns, DnsEndpoint, DnsServer, Endpoint, Strategy},
};
use serde_json::json;
use std::{
    env, fs,
    net::{IpAddr, Ipv4Addr, TcpListener},
    path::PathBuf,
    process::{Child, Command, Stdio},
    time::Duration,
};

struct Peer {
    child: Child,
    path: PathBuf,
}
impl Drop for Peer {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = fs::remove_file(&self.path);
    }
}

#[tokio::test]
#[ignore = "requires SING_BOX_BIN"]
async fn native_udp_and_tcp_dns_against_sing_box() {
    let binary = env::var_os("SING_BOX_BIN").expect("set SING_BOX_BIN");
    let port = TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let name = "answer.example.invalid";
    let peer_cfg = json!({"log":{"level":"error"},"inbounds":[{"type":"direct","tag":"queries","listen":"127.0.0.1","listen_port":port}],"route":{"rules":[{"inbound":"queries","action":"hijack-dns"}]},"dns":{"servers":[{"type":"local","tag":"unused"}],"rules":[{"domain":name,"action":"predefined","answer":["answer.example.invalid. 30 IN A 192.0.2.19"]}]}});
    let path = env::temp_dir().join(format!(
        "hopium-test-dns-peer-{:016x}.json",
        getrandom::u64().unwrap()
    ));
    fs::write(&path, peer_cfg.to_string()).unwrap();
    let child = Command::new(binary)
        .args(["run", "-c"])
        .arg(&path)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .spawn()
        .unwrap();
    let mut peer = Peer { child, path };
    tokio::time::timeout(Duration::from_secs(8), async {
        loop {
            assert!(
                peer.child.try_wait().unwrap().is_none(),
                "sing-box exited during startup"
            );
            if tokio::net::TcpStream::connect((Ipv4Addr::LOCALHOST, port))
                .await
                .is_ok()
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(30)).await;
        }
    })
    .await
    .unwrap();
    let endpoint = DnsEndpoint::new(Endpoint::new("127.0.0.1", port));
    let dns = Dns {
        strategy: Strategy::Ipv4Only,
        ..Dns::default()
    }
    .server("datagrams", DnsServer::Udp(endpoint.clone()))
    .server("stream", DnsServer::Tcp(endpoint));
    let config = Config::builder().dns(dns).build().unwrap();
    let engine = Engine::start(config).await.unwrap();
    for tag in ["datagrams", "stream"] {
        assert_eq!(
            engine.lookup(name, Some(tag)).await.unwrap(),
            vec![IpAddr::V4(Ipv4Addr::new(192, 0, 2, 19))]
        );
    }
    engine.shutdown().await;
}
