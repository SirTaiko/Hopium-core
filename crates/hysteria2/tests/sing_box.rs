//! Set SING_BOX_BIN and HOPIUM_CORE_BIN to absolute executable paths and run the ignored tests.
use hopium_hysteria2::{
    BbrProfile, ClientConfig, CongestionControl, Request, Server, ServerConfig,
};
use serde_json::{Value, json};
use std::{
    env, fs, io,
    net::{Ipv4Addr, SocketAddr},
    path::PathBuf,
    process::{Child, Command, Stdio},
    time::Duration,
};
use tempfile::TempDir;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream, UdpSocket},
    time::{sleep, timeout},
};

struct Lab {
    dir: TempDir,
    cert: String,
    key: String,
    bin: PathBuf,
}
struct Peer {
    child: Child,
    socks_port: u16,
}
impl Drop for Peer {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn set_ready_port(config: &mut Value, port: u16) {
    let inbounds = config["inbounds"].as_array_mut().unwrap();
    if let Some(socks) = inbounds.iter_mut().find(|i| i["type"] == "socks") {
        socks["listen_port"] = port.into();
    } else {
        inbounds
            .push(json!({"type":"socks","tag":"ready","listen":"127.0.0.1","listen_port":port}));
    }
}

#[test]
fn readiness_uses_the_traffic_listener_if_present() {
    let mut client = json!({"inbounds":[{"type":"socks","tag":"local","listen_port":1080}]});
    set_ready_port(&mut client, 1080);
    set_ready_port(&mut client, 1081);
    assert_eq!(
        client["inbounds"],
        json!([{"type":"socks","tag":"local","listen_port":1081}])
    );
    let mut server = json!({"inbounds":[{"type":"hysteria2","listen_port":443}]});
    set_ready_port(&mut server, 1082);
    assert_eq!(server["inbounds"][0]["listen_port"], 443);
    assert_eq!(server["inbounds"][1]["listen_port"], 1082);
}

impl Lab {
    fn new() -> Self {
        let bin = fs::canonicalize(env::var_os("SING_BOX_BIN").expect("set SING_BOX_BIN")).unwrap();
        let dir = tempfile::tempdir().unwrap();
        let result = Command::new("openssl")
            .current_dir(dir.path())
            .args([
                "req",
                "-new",
                "-x509",
                "-newkey",
                "ec",
                "-pkeyopt",
                "ec_paramgen_curve:prime256v1",
                "-nodes",
                "-days",
                "1",
                "-subj",
                "/CN=localhost",
                "-addext",
                "subjectAltName=DNS:localhost",
                "-addext",
                "basicConstraints=critical,CA:FALSE",
                "-keyout",
                "key.pem",
                "-out",
                "cert.pem",
            ])
            .output()
            .unwrap();
        assert!(result.status.success());
        let cert = fs::read_to_string(dir.path().join("cert.pem")).unwrap();
        let key = fs::read_to_string(dir.path().join("key.pem")).unwrap();
        Self {
            dir,
            cert,
            key,
            bin,
        }
    }
    async fn peer(&self, config: Value) -> Peer {
        self.run(&self.bin, config).await
    }

    async fn run(&self, bin: &std::path::Path, mut config: Value) -> Peer {
        config["log"] = json!({"level":"warn"});
        // Pick one TCP port per process, after the previous peer has
        // bound its listener. Two independent binds to :0 can reuse a port.
        let ready = free_tcp().await;
        set_ready_port(&mut config, ready);
        let path = self.dir.path().join(format!("config-{ready}.json"));
        fs::write(&path, serde_json::to_vec(&config).unwrap()).unwrap();
        let mut peer = Peer {
            socks_port: ready,
            child: Command::new(bin)
                .args(["run", "-c"])
                .arg(path)
                .current_dir(self.dir.path())
                .stdout(Stdio::null())
                .stderr(Stdio::inherit())
                .spawn()
                .unwrap(),
        };
        for _ in 0..200 {
            if TcpStream::connect((Ipv4Addr::LOCALHOST, ready))
                .await
                .is_ok()
            {
                return peer;
            }
            assert!(
                peer.child.try_wait().unwrap().is_none(),
                "peer exited during startup"
            );
            sleep(Duration::from_millis(20)).await;
        }
        panic!("sing-box startup deadline")
    }
}

async fn free_tcp() -> u16 {
    TcpListener::bind("127.0.0.1:0")
        .await
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}
async fn free_udp() -> u16 {
    UdpSocket::bind("127.0.0.1:0")
        .await
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

async fn echoes() -> (String, String) {
    let tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addresses = (
        tcp.local_addr().unwrap().to_string(),
        udp.local_addr().unwrap().to_string(),
    );
    tokio::spawn(async move {
        loop {
            let (mut stream, _) = tcp.accept().await.unwrap();
            tokio::spawn(async move {
                let (mut read, mut write) = stream.split();
                tokio::io::copy(&mut read, &mut write).await.unwrap();
                write.shutdown().await.unwrap();
            });
        }
    });
    tokio::spawn(async move {
        let mut buf = vec![0; 65535];
        loop {
            let (n, peer) = udp.recv_from(&mut buf).await.unwrap();
            udp.send_to(&buf[..n], peer).await.unwrap();
        }
    });
    addresses
}

#[tokio::test]
#[ignore = "requires SING_BOX_BIN and openssl"]
async fn rust_client_sing_box_server() {
    timeout(Duration::from_secs(30), exercise_client())
        .await
        .expect("interop deadline");
}

async fn exercise_client() {
    let lab = Lab::new();
    let port = free_udp().await;
    let inbound = json!({
        "type":"hysteria2","listen":"127.0.0.1","listen_port":port,
        "users":[{"name":"test","password":"loopback-secret"}],
        "tls":{"enabled":true,"certificate_path":"cert.pem","key_path":"key.pem"}
    });
    let config_file = |inbound: Value| json!({"log":{"level":"warn"}, "inbounds":[inbound], "outbounds":[{"type":"direct"}]});
    let peer = lab.peer(config_file(inbound.clone())).await;
    let (tcp_addr, udp_addr) = echoes().await;
    let config = |secret: &str| {
        ClientConfig::new(
            "127.0.0.1".into(),
            port,
            "localhost".into(),
            secret.into(),
            Some(lab.cert.clone()),
        )
        .unwrap()
    };
    for (name, ca) in [
        ("wrong.invalid", Some(lab.cert.clone())),
        ("localhost", None),
    ] {
        let config = ClientConfig::new(
            "127.0.0.1".into(),
            port,
            name.into(),
            "loopback-secret".into(),
            ca,
        )
        .unwrap();
        assert!(
            config.connect().await.is_err(),
            "TLS verification unexpectedly succeeded"
        );
    }
    let bad = config("wrong").connect().await;
    assert!(matches!(bad,Err(e) if e.kind()==io::ErrorKind::PermissionDenied));
    let client = config("loopback-secret").connect().await.unwrap();
    assert_eq!(
        client.congestion_control(),
        CongestionControl::Bbr(BbrProfile::Standard)
    );
    for name in ["conservative", "standard", "aggressive"] {
        let c = config("loopback-secret")
            .with_bbr_profile(name)
            .unwrap()
            .with_up_mbps(25)
            .unwrap()
            .connect()
            .await
            .unwrap();
        // The zero download request makes the peer answer "auto", overriding fixed local upload.
        assert_eq!(
            c.congestion_control(),
            CongestionControl::Bbr(BbrProfile::parse(name).unwrap())
        );
        verify_bulk(c.open_tcp(&tcp_addr).await.unwrap()).await;
    }
    let mut stream = client.open_tcp(&tcp_addr).await.unwrap();
    stream.write_all(b"native client\n").await.unwrap();
    let mut echo = [0; 14];
    stream.read_exact(&mut echo).await.unwrap();
    assert_eq!(&echo, b"native client\n");
    stream.shutdown().await.unwrap();
    assert_eq!(
        stream.read_u8().await.unwrap_err().kind(),
        io::ErrorKind::UnexpectedEof
    );
    let mut session = client.open_udp().unwrap();
    for n in [19, 4096] {
        let payload = vec![0x6a; n];
        session.send(&udp_addr, &payload).unwrap();
        let (src, returned) = session.recv().await.unwrap();
        assert_eq!(src, udp_addr);
        assert_eq!(returned, payload);
    }
    drop(peer);
    // This sing-box mode rejects a client offering zero receive rate, so a successful
    // session here positively tests transmission of the negotiated header.
    let mut limited = inbound;
    limited["ignore_client_bandwidth"] = true.into();
    limited["down_mbps"] = 1.into();
    let _peer = lab.peer(config_file(limited)).await;
    let bad = config("loopback-secret").connect().await;
    assert!(matches!(bad,Err(e) if e.kind()==io::ErrorKind::PermissionDenied));
    let client = config("loopback-secret")
        .with_bbr_profile("aggressive")
        .unwrap()
        .with_up_mbps(10)
        .unwrap()
        .with_down_mbps(10)
        .unwrap()
        .connect()
        .await
        .unwrap();
    assert_eq!(
        client.congestion_control(),
        CongestionControl::Brutal {
            bytes_per_second: 125_000
        }
    );
    verify_fixed_rate(client.open_tcp(&tcp_addr).await.unwrap()).await;
    let mut session = client.open_udp().unwrap();
    session.send(&udp_addr, b"limited").unwrap();
    assert_eq!(session.recv().await.unwrap().1, b"limited");
}

async fn verify_bulk(mut stream: impl tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin) {
    // Split to make sure the destination can apply backpressure on both legs.
    let payload: Vec<u8> = (0..256 * 1024).map(|i| (i % 251) as u8).collect();
    let mut echo = vec![0; payload.len()];
    let (mut reader, mut writer) = tokio::io::split(&mut stream);
    let (written, read) = tokio::join!(writer.write_all(&payload), reader.read_exact(&mut echo));
    written.unwrap();
    read.unwrap();
    assert_eq!(payload, echo);
}

// A 128 KiB echo requires just over one second of transmission at the negotiated
// 1 Mbit/s. Allow burst and timer margin. The outer deadline also catches stalls.
async fn verify_fixed_rate(mut stream: impl tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin) {
    let payload: Vec<u8> = (0..128 * 1024).map(|i| (i % 251) as u8).collect();
    let mut received = vec![0; payload.len()];
    let start = std::time::Instant::now();
    stream.write_all(&payload).await.unwrap();
    stream.read_exact(&mut received).await.unwrap();
    assert_eq!(received, payload);
    assert!(
        start.elapsed() >= Duration::from_millis(650),
        "negotiated fixed rate exceeded"
    );
}

async fn socks(port: u16, command: u8, addr: SocketAddr) -> (TcpStream, SocketAddr) {
    let mut stream = TcpStream::connect((Ipv4Addr::LOCALHOST, port))
        .await
        .unwrap();
    stream.write_all(&[5, 1, 0]).await.unwrap();
    let mut ack = [0; 2];
    stream.read_exact(&mut ack).await.unwrap();
    assert_eq!(ack, [5, 0]);
    let std::net::IpAddr::V4(ip) = addr.ip() else {
        panic!("IPv4 fixture")
    };
    let mut req = vec![5, command, 0, 1];
    req.extend(ip.octets());
    req.extend(addr.port().to_be_bytes());
    stream.write_all(&req).await.unwrap();
    let mut reply = [0; 10];
    stream.read_exact(&mut reply).await.unwrap();
    assert_eq!(&reply[..4], &[5, 0, 0, 1]);
    let ip = Ipv4Addr::new(reply[4], reply[5], reply[6], reply[7]);
    let port = u16::from_be_bytes([reply[8], reply[9]]);
    (stream, (ip, port).into())
}

#[tokio::test]
#[ignore = "requires SING_BOX_BIN and openssl"]
async fn sing_box_client_rust_server() {
    timeout(Duration::from_secs(30), exercise_server())
        .await
        .expect("interop deadline");
}

async fn exercise_server() {
    let lab = Lab::new();
    let config = ServerConfig::new(&lab.cert, &lab.key, vec!["loopback-secret".into()])
        .unwrap()
        .with_bandwidth(1, 0, false)
        .unwrap();
    let server = Server::bind("127.0.0.1:0".parse().unwrap(), config).unwrap();
    let addr = server.local_addr().unwrap();
    let bad = ClientConfig::new(
        "127.0.0.1".into(),
        addr.port(),
        "localhost".into(),
        "wrong".into(),
        Some(lab.cert.clone()),
    )
    .unwrap()
    .connect()
    .await;
    assert!(matches!(bad,Err(e) if e.kind()==io::ErrorKind::PermissionDenied));
    let peer = lab.peer(json!({
        "log":{"level":"warn"},
        "inbounds":[{"type":"socks","tag":"traffic","listen":"127.0.0.1"}],
        "outbounds":[{
            "type":"hysteria2","server":"127.0.0.1","server_port":addr.port(),"password":"loopback-secret","down_mbps":10,
            "tls":{"enabled":true,"server_name":"localhost","certificate_path":"cert.pem"}
        }]
    })).await;
    let (tcp_addr, udp_addr) = echoes().await;
    tokio::spawn(async move {
        loop {
            match server.accept().await.unwrap() {
                Request::Tcp(req) => {
                    tokio::spawn(async move {
                        let mut remote = TcpStream::connect(req.destination()).await.unwrap();
                        let mut stream = req.accept().await.unwrap();
                        tokio::io::copy_bidirectional(&mut stream, &mut remote)
                            .await
                            .unwrap();
                    });
                }
                Request::Udp(mut session) => {
                    tokio::spawn(async move {
                        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
                        let mut buf = vec![0; 65535];
                        while let Ok((dst, data)) = session.recv().await {
                            socket.send_to(&data, &dst).await.unwrap();
                            let (n, src) = socket.recv_from(&mut buf).await.unwrap();
                            session.send(&src.to_string(), &buf[..n]).unwrap();
                        }
                    });
                }
            }
        }
    });
    let socks_port = peer.socks_port;
    let (stream, _) = socks(socks_port, 1, tcp_addr.parse().unwrap()).await;
    verify_fixed_rate(stream).await;
    verify_socks(socks_port, tcp_addr, udp_addr).await;
}

async fn verify_socks(socks_port: u16, tcp_addr: String, udp_addr: String) {
    let (mut stream, _) = socks(socks_port, 1, tcp_addr.parse().unwrap()).await;
    stream.write_all(b"independent client").await.unwrap();
    let mut echo = [0; 18];
    stream.read_exact(&mut echo).await.unwrap();
    assert_eq!(&echo, b"independent client");
    stream.shutdown().await.unwrap();
    assert_eq!(
        stream.read_u8().await.unwrap_err().kind(),
        io::ErrorKind::UnexpectedEof
    );
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let (_control, relay) = socks(socks_port, 3, "0.0.0.0:0".parse().unwrap()).await;
    let udp_addr = udp_addr.parse::<SocketAddr>().unwrap();
    let mut header = vec![0, 0, 0, 1, 127, 0, 0, 1];
    header.extend(udp_addr.port().to_be_bytes());
    for n in [19, 4096] {
        let mut datagram = header.clone();
        datagram.extend(vec![0x63; n]);
        socket.send_to(&datagram, relay).await.unwrap();
        let mut buf = vec![0; 65535];
        let (got, _) = socket.recv_from(&mut buf).await.unwrap();
        assert_eq!(&buf[..got], datagram);
    }
}

#[tokio::test]
#[ignore = "requires SING_BOX_BIN, HOPIUM_CORE_BIN and openssl"]
async fn command_line_both_directions() {
    timeout(Duration::from_secs(30), exercise_binaries())
        .await
        .expect("interop deadline");
}

async fn exercise_binaries() {
    let lab = Lab::new();
    let core =
        fs::canonicalize(env::var_os("HOPIUM_CORE_BIN").expect("set HOPIUM_CORE_BIN")).unwrap();
    let (tcp, udp) = echoes().await;
    for (client, server) in [(&core, &lab.bin), (&lab.bin, &core)] {
        let tunnel = free_udp().await;
        let mut server_config = json!({
            "inbounds":[{
                "type":"hysteria2", "tag":"hy", "listen":"127.0.0.1", "listen_port":tunnel,
                "users":[{"name":"lab", "password":"loopback-secret"}],
                "tls":{"enabled":true, "certificate_path":"cert.pem", "key_path":"key.pem"}
            }],
            "outbounds":[{"type":"direct", "tag":"direct"}],
            "route":{"final":"direct"}
        });
        // A valid port for the offline parser check. Lab::run assigns the
        // actual ephemeral port for each invocation.
        let mut client_config = json!({
            "inbounds":[{"type":"socks", "tag":"local", "listen":"127.0.0.1", "listen_port":1080}],
            "outbounds":[{
                "type":"hysteria2", "tag":"hy", "server":"127.0.0.1", "server_port":tunnel,
                "password":"loopback-secret",
                "tls":{"enabled":true,"server_name":"localhost","certificate_path":"cert.pem"}
            }],
            "route":{"final":"hy"}
        });
        let (bad_field, mut bad_config, field_path) = if client == &core {
            (
                "outbounds",
                client_config.clone(),
                "$/outbounds/0/bbr_profile",
            )
        } else {
            (
                "inbounds",
                server_config.clone(),
                "$/inbounds/0/bbr_profile",
            )
        };
        bad_config[bad_field][0]["bbr_profile"] = "impossible".into();
        let bad_file = lab.dir.path().join("bad-bbr.json");
        fs::write(&bad_file, serde_json::to_vec(&bad_config).unwrap()).unwrap();
        let result = Command::new(&core)
            .args(["check", "-c"])
            .arg(bad_file)
            .output()
            .unwrap();
        assert!(!result.status.success());
        assert!(String::from_utf8_lossy(&result.stderr).contains(field_path));

        for name in ["", "conservative", "standard", "aggressive"] {
            server_config["inbounds"][0]["bbr_profile"] = name.into();
            client_config["outbounds"][0]["bbr_profile"] = name.into();
            let _server = lab.run(server, server_config.clone()).await;
            let client_peer = lab.run(client, client_config.clone()).await;
            let proxy = client_peer.socks_port;
            verify_socks(proxy, tcp.clone(), udp.clone()).await;
            let (stream, _) = socks(proxy, 1, tcp.parse().unwrap()).await;
            verify_bulk(stream).await;
        }
        // Exercise both binary config parsers and force a cap on the native sender.
        let outbound = &mut client_config["outbounds"][0];
        let inbound = &mut server_config["inbounds"][0];
        outbound["down_mbps"] = 10.into();
        if client == &core {
            inbound["down_mbps"] = 1.into();
            inbound["ignore_client_bandwidth"] = true.into();
            outbound["up_mbps"] = 10.into();
        } else {
            inbound["up_mbps"] = 1.into();
        }
        let _server = lab.run(server, server_config).await;
        let client_peer = lab.run(client, client_config).await;
        let (stream, _) = socks(client_peer.socks_port, 1, tcp.parse().unwrap()).await;
        verify_fixed_rate(stream).await;
    }
}
