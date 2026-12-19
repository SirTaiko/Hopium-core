//! Exercise the embedding API and a live Windows TUN stream across two revisions.
#![cfg(windows)]
use hopium_core::{Apply, Config, Engine, Mode, options::*};
use netconfig_rs::sys::InterfaceExt;
use serde_json::json;
use std::{
    io,
    net::Ipv4Addr,
    process::{Child, Command, Stdio},
    ptr,
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    time::{sleep, timeout},
};
use windows_sys::Win32::{
    Foundation::NO_ERROR,
    NetworkManagement::IpHelper::{
        ConvertInterfaceIndexToLuid, CreateIpForwardEntry2, DeleteIpForwardEntry2, FreeMibTable,
        GetIpForwardTable2, IP_ADDRESS_PREFIX, InitializeIpForwardEntry, MIB_IPFORWARD_ROW2,
    },
    Networking::WinSock::{
        AF_INET, IN_ADDR, IN_ADDR_0, MIB_IPPROTO_NETMGMT, SOCKADDR_IN, SOCKADDR_INET,
    },
};

struct Peer(Child);
impl Drop for Peer {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn row(index: u32, addr: [u8; 4], length: u8) -> MIB_IPFORWARD_ROW2 {
    let mut row = MIB_IPFORWARD_ROW2::default();
    let sockaddr = |octets| SOCKADDR_INET {
        Ipv4: SOCKADDR_IN {
            sin_family: AF_INET,
            sin_addr: IN_ADDR {
                S_un: IN_ADDR_0 {
                    S_addr: u32::from_ne_bytes(octets),
                },
            },
            ..Default::default()
        },
    };
    // These functions initialize the local row and its adapter LUID in place.
    unsafe { InitializeIpForwardEntry(&mut row) };
    assert_eq!(
        unsafe { ConvertInterfaceIndexToLuid(index, &mut row.InterfaceLuid) },
        NO_ERROR
    );
    row.DestinationPrefix = IP_ADDRESS_PREFIX {
        Prefix: sockaddr(addr),
        PrefixLength: length,
    };
    row.NextHop = sockaddr([192, 0, 2, 2]);
    row.Protocol = MIB_IPPROTO_NETMGMT;
    row.Metric = 0;
    row
}

fn routes(index: u32) -> Vec<(Ipv4Addr, u8, i32)> {
    let mut table = ptr::null_mut();
    assert_eq!(unsafe { GetIpForwardTable2(AF_INET, &mut table) }, NO_ERROR);
    assert!(!table.is_null(), "missing Windows IPv4 route table");
    // IP Helper owns the variable-size array until FreeMibTable.
    let rows = unsafe {
        std::slice::from_raw_parts((*table).Table.as_ptr(), (*table).NumEntries as usize)
    };
    let result = rows
        .iter()
        .filter(|row| row.InterfaceIndex == index)
        .map(|row| unsafe {
            let prefix = row.DestinationPrefix;
            (
                Ipv4Addr::from(prefix.Prefix.Ipv4.sin_addr.S_un.S_addr.to_ne_bytes()),
                prefix.PrefixLength,
                row.Protocol,
            )
        })
        .collect();
    unsafe { FreeMibTable(table.cast()) };
    result
}

fn route_exists(index: u32, addr: [u8; 4], length: u8) -> bool {
    routes(index).iter().any(|&(ip, bits, protocol)| {
        ip.octets() == addr && length == bits && protocol == MIB_IPPROTO_NETMGMT
    })
}

struct Conflict(MIB_IPFORWARD_ROW2);
impl Conflict {
    fn create(index: u32, addr: [u8; 4], length: u8) -> Self {
        let row = row(index, addr, length);
        assert_eq!(unsafe { CreateIpForwardEntry2(&row) }, NO_ERROR);
        Self(row)
    }
}
impl Drop for Conflict {
    fn drop(&mut self) {
        unsafe { DeleteIpForwardEntry2(&self.0) };
    }
}

#[tokio::test]
#[ignore = "uses administrator, Wintun and SING_BOX_BIN on an isolated Windows machine"]
async fn keep_tun_stream_through_reload_and_mode_switch() {
    timeout(Duration::from_secs(60), exercise_reload())
        .await
        .unwrap();
}

#[tokio::test]
#[ignore = "uses administrator and Wintun on an isolated Windows machine"]
async fn changing_owned_wintun_optimisation_requires_restart() {
    for (profile, next) in [
        (Optimisation::Client, Optimisation::Server),
        (Optimisation::Server, Optimisation::Client),
    ] {
        let name = format!("rbox{:x}", getrandom::u32().unwrap());
        let config = Config::builder().optimisation(profile).inbound(
            "test",
            Inbound::Tun(Tun {
                interface_name: name,
                address: vec!["192.0.2.1/30".parse().unwrap()],
                dns_mode: TunDns::Disabled,
                ..Default::default()
            }),
        );
        let core = Engine::start(config.clone().build().unwrap())
            .await
            .unwrap();
        let revision = core.status().revision;
        assert_eq!(
            core.apply(config.optimisation(next).build().unwrap())
                .await
                .unwrap(),
            Apply::RestartRequired
        );
        assert_eq!(core.status().revision, revision);
        core.shutdown().await;
    }
}

async fn exchange(tcp: &mut TcpStream, payload: &[u8]) -> io::Result<()> {
    tcp.write_all(payload).await?;
    let mut reply = vec![0; payload.len()];
    tcp.read_exact(&mut reply).await?;
    assert_eq!(reply, payload);
    Ok(())
}

async fn exercise_reload() {
    let addr = Ipv4Addr::LOCALHOST;
    let reference = std::env::var_os("SING_BOX_BIN").expect("set SING_BOX_BIN");
    let echo = TcpListener::bind((addr, 0)).await.unwrap();
    let port = echo.local_addr().unwrap().port();
    tokio::spawn(async move {
        loop {
            let (mut client, _) = echo.accept().await.unwrap();
            tokio::spawn(async move {
                let (mut r, mut w) = client.split();
                let _ = tokio::io::copy(&mut r, &mut w).await;
            });
        }
    });
    let reserved = TcpListener::bind((addr, 0)).await.unwrap();
    let vp = reserved.local_addr().unwrap().port();
    drop(reserved);
    let id = "11111111-2222-4333-8444-555555555555";
    let server = json!({"log":{"disabled":true},"inbounds":[{"type":"vless","listen":"127.0.0.1","listen_port":vp,"users":[{"uuid":id}]}],
        "outbounds":[{"type":"direct","tag":"out"}],"route":{"rules":[{"ip_cidr":"198.51.100.40","action":"route","outbound":"out","override_address":"127.0.0.1"},{"action":"reject"}]}});
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("peer.json");
    std::fs::write(&path, server.to_string()).unwrap();
    let mut peer = Peer(
        Command::new(reference)
            .args(["run", "-c"])
            .arg(path)
            .stdout(Stdio::null())
            .spawn()
            .unwrap(),
    );
    loop {
        assert!(peer.0.try_wait().unwrap().is_none());
        if TcpStream::connect((addr, vp)).await.is_ok() {
            break;
        }
        sleep(Duration::from_millis(25)).await;
    }
    let name = format!("rbox{:x}", getrandom::u32().unwrap());
    let prefixes = |addresses: &[&str]| {
        addresses
            .iter()
            .map(|a| a.parse::<IpNet>().unwrap())
            .collect::<Vec<_>>()
    };
    let mut tun = Tun {
        interface_name: name.clone(),
        address: prefixes(&["192.0.2.1/30", "2001:db8:23::1/126"]),
        mtu: 1400,
        auto_route: true,
        dns_mode: TunDns::Disabled,
        route_address: prefixes(&["198.51.100.32/28", "203.0.113.66/32", "203.0.113.68/32"]),
        route_exclude_address: prefixes(&[
            "198.51.100.41/32",
            "203.0.113.66/32",
            "203.0.113.68/32",
        ]),
        ..Default::default()
    };
    let config = |tun: &Tun, routing: &Routing| {
        Config::builder()
            .inbound("test", Inbound::Tun(tun.clone()))
            .outbound(
                "transport",
                Outbound::Vless(VlessClient {
                    endpoint: Endpoint::new("127.0.0.1", vp),
                    user: hopium_core::vless::parse_uuid(id).unwrap(),
                    network: Some(Network::Tcp),
                    reality: None,
                    dial: Default::default(),
                }),
            )
            .routing(routing.clone())
            .build()
            .unwrap()
    };
    let mut routing = Routing::default();
    let core = Engine::start(config(&tun, &routing)).await.unwrap();
    let adapter = || netconfig_rs::Interface::try_from_alias(&name);
    let interface = || adapter().and_then(|i| i.index());
    let index = interface().unwrap();
    let assert_mtu = |mtu| {
        let tun = adapter().unwrap();
        assert_eq!(tun.mtu_v4().unwrap(), mtu);
        assert_eq!(tun.mtu_v6().unwrap(), mtu);
    };
    assert_mtu(1400);
    let mut tcp = TcpStream::connect(("198.51.100.40", port)).await.unwrap();
    exchange(&mut tcp, b"revision one").await.unwrap();
    routing.rules.push(Rule::new(
        Traffic {
            mode: Some(Mode::Direct),
            ..Default::default()
        },
        Action::Reject,
    ));
    assert_eq!(
        core.apply_revision(config(&tun, &routing), Some(1))
            .await
            .unwrap(),
        Apply::Applied(2)
    );
    core.set_mode(Mode::Direct);
    assert_eq!(index, interface().unwrap());
    exchange(&mut tcp, b"revision two").await.unwrap();
    // The kernel may finish the handshake before the route rejects the new stream.
    let mut new = TcpStream::connect(("198.51.100.40", port)).await.unwrap();
    let _ = new.write_all(b"deny").await;
    assert!(new.read_u8().await.is_err());
    core.set_mode(Mode::Rule);
    let mut again = TcpStream::connect(("198.51.100.40", port)).await.unwrap();
    exchange(&mut again, b"Rule restored").await.unwrap();
    tun.mtu = 1500;
    let exclusions = prefixes(&["198.51.100.42/32", "203.0.113.66/32", "203.0.113.68/32"]);
    tun.route_exclude_address = exclusions.clone();
    let old_routes = routes(index);
    assert_eq!(
        core.apply_revision(config(&tun,&routing), Some(2)).await.unwrap_or_else(|error| {
            panic!("exclusion rotation failed: {error}; old Wintun routes: {old_routes:?}; current: {:?}", routes(index))
        }),
        Apply::Applied(3)
    );
    assert_eq!(index, interface().unwrap());
    assert_mtu(1500);
    assert!(route_exists(index, [198, 51, 100, 40], 31));
    assert!(!route_exists(index, [198, 51, 100, 40], 32));
    assert!(route_exists(index, [198, 51, 100, 43], 32));
    exchange(&mut tcp, b"revision three at MTU 1500")
        .await
        .unwrap();
    let mut at_1500 = TcpStream::connect(("198.51.100.40", port)).await.unwrap();
    let body: Vec<_> = (0..32_769).map(|i| (i % 251) as u8).collect();
    exchange(&mut at_1500, &body).await.unwrap();

    // Force a duplicate in an independently reserved TEST-NET prefix with no
    // legacy on-link parent route. The preceding /32 has to be rolled back.
    tun.mtu = 1400;
    tun.route_exclude_address = prefixes(&["198.51.100.42/32"]);
    let conflict = Conflict::create(index, [203, 0, 113, 68], 32);
    let error = core
        .apply_revision(config(&tun, &routing), Some(3))
        .await
        .unwrap_err();
    assert!(error.to_string().contains("203.0.113.68/32"), "{error}");
    assert_eq!(core.status().revision, 3);
    assert_eq!(index, interface().unwrap());
    assert_mtu(1500);
    assert!(route_exists(index, [198, 51, 100, 40], 31));
    assert!(!route_exists(index, [203, 0, 113, 66], 32));
    assert!(route_exists(index, [203, 0, 113, 68], 32));
    exchange(&mut tcp, b"route rollback preserved the stream")
        .await
        .unwrap();
    drop(conflict);
    assert!(!route_exists(index, [203, 0, 113, 68], 32));
    tun.route_exclude_address = exclusions;
    assert_eq!(
        core.apply_revision(config(&tun, &routing), Some(3))
            .await
            .unwrap(),
        Apply::Applied(4)
    );
    assert_eq!(index, interface().unwrap());
    assert_mtu(1400);
    exchange(&mut tcp, b"revision four at MTU 1400")
        .await
        .unwrap();

    tun.interface_name = "new-rbox".into();
    assert_eq!(
        core.apply(config(&tun, &routing)).await.unwrap(),
        Apply::RestartRequired
    );
    assert_eq!(core.status().revision, 4);
    assert_eq!(index, interface().unwrap());
    exchange(&mut tcp, b"still revision four").await.unwrap();
    core.shutdown().await;
    while interface().is_ok() {
        sleep(Duration::from_millis(50)).await;
    }
}
