use super::{IpNet, Resolver, TcpOptions};
use crate::vless::reality::Reality;
use std::{
    collections::HashMap,
    net::{IpAddr, SocketAddr},
    path::PathBuf,
    time::Duration,
};

/// An IP literal or hostname and a port. A DNS transport may use port 0
/// to select its standard port. Outbound proxies require a nonzero port.
#[derive(Clone, PartialEq, Eq)]
pub struct Endpoint {
    pub host: String,
    pub port: u16,
}

impl Endpoint {
    pub fn new(host: impl Into<String>, port: u16) -> Self {
        Self {
            host: host.into(),
            port,
        }
    }
}

impl From<SocketAddr> for Endpoint {
    fn from(addr: SocketAddr) -> Self {
        Self::new(addr.ip().to_string(), addr.port())
    }
}

#[derive(Clone, PartialEq, Eq)]
pub enum Pem {
    Inline(String),
    File(PathBuf),
}

/// Custom trust anchors replace the default roots. An empty name uses the
/// server host. Certificate verification is always enabled.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct ClientTls {
    pub server_name: String,
    pub certificate: Option<Pem>,
}

#[derive(Clone, Default, PartialEq, Eq)]
pub struct Credentials {
    pub username: String,
    pub password: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProxyProtocol {
    Socks5,
    Http,
    Mixed,
}

/// Local proxy, tunnel or authenticated server. Port 0 asks the OS to
/// allocate an available port. Use [`crate::Engine::listeners`] to read it.
#[derive(Clone)]
pub enum Inbound {
    Proxy {
        protocol: ProxyProtocol,
        listen: SocketAddr,
        users: Vec<Credentials>,
    },
    Tun(Tun),
    Vless(VlessServer),
    Hysteria2(Hysteria2Server),
}

impl Inbound {
    pub fn socks(listen: impl Into<SocketAddr>) -> Self {
        Self::Proxy {
            protocol: ProxyProtocol::Socks5,
            listen: listen.into(),
            users: vec![],
        }
    }
    pub fn http(listen: impl Into<SocketAddr>) -> Self {
        Self::Proxy {
            protocol: ProxyProtocol::Http,
            listen: listen.into(),
            users: vec![],
        }
    }
    pub fn mixed(listen: impl Into<SocketAddr>) -> Self {
        Self::Proxy {
            protocol: ProxyProtocol::Mixed,
            listen: listen.into(),
            users: vec![],
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum TunDns {
    /// Hijack if automatic routing is enabled, otherwise leave DNS alone.
    #[default]
    Auto,
    Disabled,
    Native,
    Hijack,
}

/// Native TUN. At least one interface prefix is required. Zero MTU and
/// routing indices select the platform defaults.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct Tun {
    pub interface_name: String,
    pub address: Vec<IpNet>,
    pub mtu: u16,
    pub auto_route: bool,
    pub auto_redirect: bool,
    pub strict_route: bool,
    pub dns_mode: TunDns,
    pub dns_address: Vec<IpAddr>,
    pub route_address: Vec<IpNet>,
    pub route_exclude_address: Vec<IpNet>,
    pub iproute2_rule_index: u32,
    pub iproute2_table_index: u32,
}

#[derive(Clone)]
pub struct RealityServer {
    pub server_name: String,
    pub handshake: Endpoint,
    pub private_key: String,
    pub short_ids: Vec<String>,
}

/// Users are canonical UUID bytes. REALITY enables Vision for every user.
#[derive(Clone)]
pub struct VlessServer {
    pub listen: SocketAddr,
    pub users: Vec<[u8; 16]>,
    pub reality: Option<RealityServer>,
}

pub use hopium_hysteria2::BbrProfile;

/// Bandwidth limits in Mbit/s. Zero leaves the corresponding limit unset.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct Hysteria2Options {
    pub up_mbps: u32,
    pub down_mbps: u32,
    pub bbr_profile: BbrProfile,
    /// Per-stream receive credit in bytes, from 256 KiB through 32 MiB.
    pub quic_stream_receive_window: Option<u32>,
    /// Requested socket buffer size in bytes, Linux only.
    pub udp_receive_buffer_size: Option<usize>,
}

#[derive(Clone, Default, PartialEq, Eq)]
pub struct Hysteria2ListenerOptions {
    pub transport: Hysteria2Options,
    pub ignore_client_bandwidth: bool,
    /// Total retransmission budget in bytes, from 32 MiB through 256 MiB.
    pub stream_send_budget: Option<usize>,
    /// Admission limit for new connections. Can be changed on a running listener.
    pub quic_peer_limit: Option<u16>,
    /// Number of Linux UDP sockets sharing the listener, from 1 through 16.
    /// On Linux the server profile normally uses one socket per Tokio worker
    /// up to four. With two workers and no request for parallel reads it uses six.
    pub udp_sockets: Option<usize>,
    /// Separate UDP dispatch from connection work. Automatic on Linux servers
    /// with two workers and six sockets or at least four of each.
    /// To opt in to parallel reads, use [`crate::Config::with_hysteria2_parallel_intake`].
    pub udp_receive_thread: Option<bool>,
    pub udp_send_buffer_size: Option<usize>,
}

#[derive(Clone, PartialEq, Eq)]
pub struct Hysteria2Server {
    pub listen: SocketAddr,
    pub passwords: Vec<String>,
    pub certificate: Pem,
    pub key: Pem,
    pub options: Hysteria2ListenerOptions,
}

#[derive(Clone, Default)]
pub struct DialOptions {
    pub resolver: Option<Resolver>,
    pub tcp: TcpOptions,
}

#[derive(Clone)]
pub struct SocksClient {
    pub endpoint: Endpoint,
    pub credentials: Option<Credentials>,
    pub dial: DialOptions,
}

/// Plain VLESS uses legacy UDP framing. REALITY enables Vision and XUDP.
/// Set `network` to restrict the endpoint to one transport.
#[derive(Clone)]
pub struct VlessClient {
    pub endpoint: Endpoint,
    pub user: [u8; 16],
    pub reality: Option<Reality>,
    pub network: Option<Network>,
    pub dial: DialOptions,
}

#[derive(Clone)]
pub struct Hysteria2Client {
    pub endpoint: Endpoint,
    pub password: String,
    pub tls: ClientTls,
    pub resolver: Option<Resolver>,
    pub transport: Hysteria2Options,
    /// Connection-wide receive credit in bytes, from 256 KiB through 32 MiB.
    pub quic_receive_window: Option<u32>,
    /// Allow TCP data before the remote destination confirms the connection.
    pub fast_open: bool,
}

impl Hysteria2Client {
    pub fn new(endpoint: impl Into<Endpoint>, password: impl Into<String>) -> Self {
        Self {
            endpoint: endpoint.into(),
            password: password.into(),
            tls: ClientTls::default(),
            resolver: None,
            transport: Hysteria2Options::default(),
            quic_receive_window: None,
            fast_open: false,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Network {
    Tcp,
    Udp,
}

impl Network {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::Tcp => "tcp",
            Self::Udp => "udp",
        }
    }
}

#[derive(Clone, Default)]
pub struct Selector {
    pub members: Vec<String>,
    /// An empty selection uses the first member.
    pub default: String,
    pub interrupt_existing: bool,
}

#[derive(Clone, Default)]
pub struct UrlTest {
    pub members: Vec<String>,
    pub url: String,
    /// Zero durations select the defaults of 3 minutes, 30 minutes and 50 ms.
    pub interval: Duration,
    pub idle_timeout: Duration,
    pub tolerance: Duration,
    pub resolvers: HashMap<String, Resolver>,
    pub interrupt_existing: bool,
}

#[derive(Clone)]
pub enum Outbound {
    Direct(DialOptions),
    Block,
    Socks(SocksClient),
    Vless(VlessClient),
    Hysteria2(Hysteria2Client),
    Selector(Selector),
    UrlTest(UrlTest),
}

impl Outbound {
    pub fn direct() -> Self {
        Self::Direct(DialOptions::default())
    }

    pub fn socks(endpoint: impl Into<Endpoint>) -> Self {
        Self::Socks(SocksClient {
            endpoint: endpoint.into(),
            credentials: None,
            dial: DialOptions::default(),
        })
    }

    pub fn vless(endpoint: impl Into<Endpoint>, user: [u8; 16]) -> Self {
        Self::Vless(VlessClient {
            endpoint: endpoint.into(),
            user,
            reality: None,
            network: None,
            dial: DialOptions::default(),
        })
    }
}
