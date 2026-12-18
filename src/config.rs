use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use ipnet::IpNet;
use jsonschema::error::ValidationErrorKind;
use serde::{Deserialize, Deserializer, de::DeserializeOwned};
use serde_json::Value;

pub const SCHEMA: &str = include_str!("../doc/config.schema.json");
pub const MAX_CONFIG_BYTES: usize = 4 * 1024 * 1024;
#[jsonschema::validator(
    path = "doc/config.schema.json",
    methods = { is_valid = false, iter_errors = false, evaluate = false }
)]
struct ConfigSchema;

#[derive(thiserror::Error, Debug)]
#[error("{path}: {message}")]
pub struct ConfigError {
    pub path: String,
    pub message: &'static str,
}

fn error(path: impl Into<String>, message: &'static str) -> ConfigError {
    ConfigError {
        path: path.into(),
        message,
    }
}

pub(crate) use crate::input::read_regular_file;

pub(crate) fn read_pem(path: &Path) -> std::io::Result<String> {
    String::from_utf8(read_regular_file(path, 1_048_576)?)
        .map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidData, "invalid UTF-8 PEM file"))
}

pub(crate) fn one_many<'de, T, D>(de: D) -> Result<Vec<T>, D::Error>
where
    T: DeserializeOwned,
    D: Deserializer<'de>,
{
    let v = Value::deserialize(de)?;
    if v.is_array() {
        serde_json::from_value(v).map_err(serde::de::Error::custom)
    } else {
        serde_json::from_value(v)
            .map(|v| vec![v])
            .map_err(serde::de::Error::custom)
    }
}

#[derive(Clone, PartialEq, Deserialize, Default)]
#[serde(default)]
pub(crate) struct User {
    pub username: String,
    pub password: String,
    pub uuid: String,
    pub flow: String,
}
#[derive(Clone, PartialEq, Deserialize, Default)]
#[serde(default)]
pub(crate) struct Handshake {
    pub server: String,
    pub server_port: u16,
}
#[derive(Clone, PartialEq, Deserialize, Default)]
#[serde(default)]
pub(crate) struct RealityKeys {
    pub public_key: String,
    #[serde(deserialize_with = "one_many")]
    pub short_id: Vec<String>,
    pub private_key: String,
    pub handshake: Handshake,
}
#[derive(Clone, PartialEq, Deserialize, Default)]
#[serde(default)]
pub(crate) struct Utls {
    pub fingerprint: String,
}
#[derive(Clone, PartialEq, Deserialize, Default)]
#[serde(default)]
pub(crate) struct Tls {
    pub reality: Option<RealityKeys>,
    pub utls: Utls,
    pub server_name: String,
    #[serde(deserialize_with = "one_many")]
    pub certificate: Vec<String>,
    pub certificate_path: Option<PathBuf>,
    #[serde(deserialize_with = "one_many")]
    pub key: Vec<String>,
    pub key_path: Option<PathBuf>,
}
impl Tls {
    fn load(&mut self, base: &Path, path: &str, server: bool) -> Result<(), ConfigError> {
        for (inline, file, field, required) in [
            (
                &mut self.certificate,
                &self.certificate_path,
                "certificate",
                server,
            ),
            (&mut self.key, &self.key_path, "key", server),
        ] {
            if let Some(file) = file {
                if !inline.is_empty() {
                    return Err(error(
                        format!("{path}/{field}"),
                        "choose inline PEM or file",
                    ));
                }
                let content = read_pem(&base.join(file)).map_err(|_| {
                    error(
                        format!("{path}/{field}_path"),
                        "cannot read PEM file within size limit",
                    )
                })?;
                inline.push(content);
            }
            if required && inline.is_empty() {
                return Err(error(format!("{path}/{field}"), "required PEM missing"));
            }
        }
        Ok(())
    }
}

#[derive(Clone, PartialEq, Deserialize)]
pub(crate) struct Inbound {
    #[serde(rename = "type")]
    pub kind: String,
    #[serde(default)]
    pub tag: String,
    #[serde(default = "loopback")]
    pub listen: IpAddr,
    #[serde(default)]
    pub interface_name: String,
    #[serde(default)]
    pub auto_route: bool,
    #[serde(default)]
    pub auto_redirect: bool,
    #[serde(default)]
    pub strict_route: bool,
    #[serde(default)]
    pub dns_mode: String,
    #[serde(skip)]
    pub hijack_by_port: bool,
    #[serde(default, deserialize_with = "one_many")]
    pub dns_address: Vec<IpAddr>,
    #[serde(default, deserialize_with = "one_many")]
    pub route_address: Vec<IpNet>,
    #[serde(default, deserialize_with = "one_many")]
    pub route_exclude_address: Vec<IpNet>,
    #[serde(default)]
    pub iproute2_rule_index: u32,
    #[serde(default)]
    pub iproute2_table_index: u32,
    #[serde(default, deserialize_with = "one_many")]
    pub address: Vec<IpNet>,
    #[serde(default = "tun_mtu")]
    pub mtu: u16,
    #[serde(default)]
    pub listen_port: u16,
    #[serde(default)]
    pub up_mbps: u32,
    #[serde(default)]
    pub bbr_profile: String,
    #[serde(default)]
    pub down_mbps: u32,
    #[serde(default)]
    pub ignore_client_bandwidth: bool,
    #[serde(default)]
    pub stream_send_budget: Option<usize>,
    #[serde(default)]
    pub quic_peer_limit: Option<u16>,
    #[serde(default)]
    pub quic_stream_receive_window: Option<u32>,
    #[serde(default)]
    pub udp_sockets: Option<usize>,
    #[serde(default)]
    pub udp_receive_thread: Option<bool>,
    #[serde(default)]
    pub udp_receive_buffer_size: Option<usize>,
    #[serde(default)]
    pub udp_send_buffer_size: Option<usize>,
    #[serde(default)]
    pub users: Vec<User>,
    #[cfg(feature = "vless-inbound")]
    #[serde(skip)]
    pub vless_users: Arc<[[u8; 16]]>,
    #[cfg(feature = "vless-inbound")]
    #[serde(skip)]
    pub vless_reality: Option<Arc<hopium_reality_server::Server>>,
    #[serde(default)]
    pub tls: Tls,
}
fn tun_mtu() -> u16 {
    u16::MAX
}
fn loopback() -> IpAddr {
    Ipv4Addr::LOCALHOST.into()
}
impl Inbound {
    pub(crate) fn same_binding(&self, next: &Self) -> bool {
        if self.kind == "hysteria2" && self.quic_peer_limit != next.quic_peer_limit {
            // Only the admission override is hot. Keep comparing every
            // socket, credential and transport setting for equality.
            let mut updated = self.clone();
            updated.quic_peer_limit = next.quic_peer_limit;
            updated == *next
        } else {
            self == next
        }
    }

    pub fn addr(&self) -> SocketAddr {
        SocketAddr::new(self.listen, self.listen_port)
    }
}

#[derive(Clone, PartialEq, Deserialize)]
#[serde(untagged)]
pub(crate) enum ResolverRef {
    Tag(String),
    Options {
        server: String,
        #[serde(default)]
        strategy: String,
    },
}
impl ResolverRef {
    pub fn tag(&self) -> &str {
        match self {
            Self::Tag(s) => s,
            Self::Options { server, .. } => server,
        }
    }
    pub fn strategy(&self) -> Option<&str> {
        match self {
            Self::Options { strategy, .. } if !strategy.is_empty() => Some(strategy),
            _ => None,
        }
    }
}

#[derive(Clone, Copy)]
pub(crate) struct TcpOptions {
    pub connect: std::time::Duration,
    pub idle: std::time::Duration,
    pub interval: std::time::Duration,
}
impl Default for TcpOptions {
    fn default() -> Self {
        use std::time::Duration as D;
        Self {
            connect: D::from_secs(5),
            idle: D::from_secs(300),
            interval: D::from_secs(75),
        }
    }
}

pub(crate) struct VlessClient {
    pub user: [u8; 16],
    pub reality: Option<crate::vless::reality::Reality>,
}

#[derive(Clone, Deserialize, Default)]
#[serde(default)]
pub(crate) struct Outbound {
    #[serde(skip)]
    pub url_test: Option<Arc<crate::urltest::Settings>>,
    #[serde(skip)]
    pub vless: Option<Arc<VlessClient>>,
    pub connect_timeout: String,
    pub tcp_keep_alive: String,
    pub tcp_keep_alive_interval: String,
    #[serde(skip)]
    pub tcp_options: TcpOptions,
    #[serde(rename = "type")]
    pub kind: String,
    pub tag: String,
    #[serde(skip)]
    pub server_ip: Option<IpAddr>,
    pub server: String,
    pub server_port: u16,
    pub domain_resolver: Option<ResolverRef>,
    pub username: String,
    pub password: String,
    pub uuid: String,
    pub tls: Tls,
    pub network: String,
    pub packet_encoding: Option<String>,
    pub flow: String,
    pub down_mbps: u32,
    pub up_mbps: u32,
    pub bbr_profile: String,
    pub udp_receive_buffer_size: Option<usize>,
    pub quic_receive_window: Option<u32>,
    pub quic_stream_receive_window: Option<u32>,
    pub fast_open: bool,
    pub outbounds: Vec<String>,
    pub default: String,
    pub interrupt_exist_connections: bool,
    pub url: String,
    pub interval: String,
    pub idle_timeout: String,
    pub tolerance: u16,
    pub probe_domain_resolvers: HashMap<String, crate::urltest::ProbeResolver>,
}

use crate::route::Rule;
#[derive(Clone, Default, Deserialize)]
#[serde(default)]
pub(crate) struct Route {
    pub rule_set: Vec<crate::ruleset::Spec>,
    #[serde(skip)]
    cache_path: Option<PathBuf>,
    pub default_domain_resolver: Option<ResolverRef>,
    pub auto_detect_interface: bool,
    pub rules: Vec<Rule>,
    #[serde(rename = "final")]
    pub default: String,
}
#[derive(Clone, Default, Deserialize)]
#[serde(default)]
pub(crate) struct Log {
    pub timestamp: bool,
    pub disabled: bool,
    pub level: String,
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct CacheFile {
    enabled: bool,
    store_fakeip: bool,
    path: Option<PathBuf>,
}
#[derive(Deserialize, Default)]
#[serde(default)]
struct Experimental {
    cache_file: CacheFile,
}

#[derive(Clone, Copy, PartialEq, Eq, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub(crate) enum Optimisation {
    #[default]
    Client,
    Server,
}

impl Optimisation {
    pub(crate) fn max_flows(self) -> usize {
        match self {
            Self::Client => 512,
            Self::Server => 4096,
        }
    }

    pub(crate) fn connection_slots(self) -> usize {
        match self {
            Self::Client => 256,
            Self::Server => 2048,
        }
    }

    #[cfg(all(feature = "hysteria2-inbound", target_os = "linux"))]
    pub(crate) fn hysteria_socket_plan(
        self,
        workers: usize,
        sockets: Option<usize>,
        separate: Option<bool>,
    ) -> (usize, bool) {
        let server = self == Self::Server;
        let count = sockets.unwrap_or(if server { workers.clamp(1, 4) } else { 1 });
        // On the four-worker server, the endpoint can wait behind a large
        // batch of busy connections. Smaller runtimes retain their layout.
        let dedicated = separate.unwrap_or(server && workers >= 4 && count >= 4);
        (count, dedicated)
    }

    #[cfg(feature = "hysteria2-inbound")]
    pub(crate) fn hysteria_limits(self) -> hopium_hysteria2::ServerLimits {
        hopium_hysteria2::ServerLimits {
            peers: match self {
                Self::Client => 32,
                Self::Server => 1024,
            },
            udp_burst: self == Self::Server,
        }
    }
}

#[derive(Deserialize)]
struct ApiListener {
    listen: IpAddr,
    // JSON Schema permits integral numbers written as 8000.0 or 8e3.
    // Every integer in the port range is exactly representable by f64.
    listen_port: f64,
}

impl ApiListener {
    fn address(self) -> Result<SocketAddr, ConfigError> {
        if self.listen_port.fract() != 0.0 || !(1.0..=65535.0).contains(&self.listen_port) {
            return Err(error("$/services/0/listen_port", "invalid API port"));
        }
        Ok(SocketAddr::new(self.listen, self.listen_port as u16))
    }
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct Input {
    services: Vec<ApiListener>,
    experimental: Experimental,
    optimisation: Optimisation,
    log: Log,
    dns: Option<crate::dns::DnsConfig>,
    inbounds: Vec<Inbound>,
    outbounds: Vec<Outbound>,
    route: Route,
}

#[derive(Clone)]
pub struct Config {
    api_listener: Option<SocketAddr>,
    pub(crate) optimisation: Optimisation,
    pub(crate) log: Log,
    pub(crate) dns: Option<Arc<crate::dns::DnsConfig>>,
    pub(crate) inbounds: Vec<Inbound>,
    pub(crate) outbounds: Vec<Outbound>,
    pub(crate) route: Route,
    pub(crate) indices: HashMap<String, usize>,
    // Validation already builds the QUIC/TLS settings. Transfer these to
    // the engine when it owns the configuration exclusively.
    pub(crate) hy_clients: HashMap<String, Arc<hopium_hysteria2::ClientConfig>>,
    #[cfg(feature = "hysteria2-inbound")]
    pub(crate) hy_servers: HashMap<String, Arc<hopium_hysteria2::ServerConfig>>,
}

impl Config {
    pub fn parse(json: &str) -> Result<Self, ConfigError> {
        Self::parse_at(json, Path::new("."))
    }

    /// Relative PEM paths use this directory. Validation never opens a socket.
    pub fn parse_at(json: &str, base: &Path) -> Result<Self, ConfigError> {
        Self::decode(Self::validated_json(json)?, base)
    }

    /// Validate once and retain the original fields for the CLI and its local API.
    /// The returned document can contain credentials. Do not log it.
    pub fn parse_document(json: &str) -> Result<(Self, Value), ConfigError> {
        let value = Self::validated_json(json)?;
        Ok((Self::decode(&value, Path::new("."))?, value))
    }

    fn validated_json(json: &str) -> Result<Value, ConfigError> {
        if json.len() > MAX_CONFIG_BYTES {
            return Err(error("$", "configuration exceeds size limit"));
        }
        let value: Value = crate::json::parse(json).map_err(|e| {
            error(
                format!("line {}, column {}", e.line(), e.column()),
                "invalid JSON or duplicate member",
            )
        })?;
        // Preserve the field path even if the schema's oneOf rejects
        // the entire object. In particular serde Option accepts null.
        for section in ["inbounds", "outbounds"] {
            if let Some(entries) = value.get(section).and_then(Value::as_array) {
                for (i, entry) in entries.iter().enumerate() {
                    let Some(limit) = entry.get("quic_peer_limit") else {
                        continue;
                    };
                    if section != "inbounds"
                        || entry.get("type").and_then(Value::as_str) != Some("hysteria2")
                    {
                        return Err(error(
                            format!("$/{section}/{i}/quic_peer_limit"),
                            "only valid on a Hysteria2 inbound",
                        ));
                    }
                    if !matches!(limit.as_u64(), Some(1..=65535)) {
                        return Err(error(
                            format!("$/{section}/{i}/quic_peer_limit"),
                            "expected an integer from 1 to 65535",
                        ));
                    }
                }
            }
        }
        if let Some(inbounds) = value.get("inbounds").and_then(Value::as_array) {
            for (index, inbound) in inbounds.iter().enumerate() {
                if inbound.get("type").and_then(Value::as_str) == Some("tun")
                    && inbound.get("stack").is_some()
                {
                    return Err(error(
                        format!("$/inbounds/{index}/stack"),
                        "remove stack: TUN uses the built-in TCP/IP stack",
                    ));
                }
            }
        }
        if let Err(e) = ConfigSchema::validate(&value) {
            let mut path = format!("${}", e.instance_path());
            let message = match e.kind() {
                ValidationErrorKind::AdditionalProperties { unexpected } => {
                    if let Some(key) = unexpected.first() {
                        path.push('/');
                        path.push_str(&key.escape_default().to_string());
                    }
                    "unsupported field"
                }
                ValidationErrorKind::Required { property } => {
                    path.push('/');
                    path.push_str(property.as_str().unwrap_or("?"));
                    "required field missing"
                }
                _ => "invalid or unsupported value",
            };
            return Err(error(path, message));
        }
        Ok(value)
    }

    fn decode<'de>(value: impl Deserializer<'de>, base: &Path) -> Result<Self, ConfigError> {
        let mut input: Input = serde_path_to_error::deserialize(value)
            .map_err(|e| error(format!("$.{}", e.path()), "invalid typed field"))?;
        let cache = input.experimental.cache_file;
        if cache.store_fakeip && !cfg!(feature = "fakeip") {
            return Err(error(
                "$/experimental/cache_file/store_fakeip",
                "FakeIP requires fakeip feature",
            ));
        }
        input.route.cache_path = cache
            .enabled
            .then(|| base.join(cache.path.as_deref().unwrap_or(Path::new("cache.db"))));
        if let Some(dns) = &mut input.dns {
            let path = (cache.enabled && cache.store_fakeip)
                .then(|| base.join(cache.path.unwrap_or_else(|| PathBuf::from("cache.db"))));
            dns.configure_cache(path);
        }
        let mut cfg = Config {
            api_listener: input
                .services
                .into_iter()
                .next()
                .map(ApiListener::address)
                .transpose()?,
            optimisation: input.optimisation,
            dns: input.dns.map(Arc::new),
            log: input.log,
            inbounds: input.inbounds,
            outbounds: input.outbounds,
            route: input.route,
            indices: HashMap::new(),
            hy_clients: HashMap::new(),
            #[cfg(feature = "hysteria2-inbound")]
            hy_servers: HashMap::new(),
        };
        cfg.validate(base)?;
        Ok(cfg)
    }

    /// Address reserved by the CLI control service, if configured. An
    /// embedded Engine leaves this listener to the host application.
    pub fn api_listener(&self) -> Option<SocketAddr> {
        self.api_listener
    }

    pub fn log_timestamp(&self) -> bool {
        self.log.timestamp
    }
    pub fn log_level(&self) -> &str {
        if self.log.disabled {
            "off"
        } else if self.log.level.is_empty() {
            "info"
        } else {
            &self.log.level
        }
    }

    fn validate(&mut self, base: &Path) -> Result<(), ConfigError> {
        let mut inbound_tags = HashSet::new();
        let mut tun_names = HashSet::new();
        let mut managed = false;
        let mut sockets = Vec::new();
        if let Some(address) = self.api_listener {
            sockets.push((false, address));
        }
        for (i, listener) in self.inbounds.iter_mut().enumerate() {
            let p = format!("$/inbounds/{i}");
            if listener.kind == "vless" && !cfg!(feature = "vless-inbound") {
                return Err(error(
                    format!("{p}/type"),
                    "VLESS inbound requires vless-inbound feature",
                ));
            }
            if listener.tag.is_empty() {
                listener.tag = i.to_string();
            }
            if !inbound_tags.insert(listener.tag.clone()) {
                return Err(error(format!("{p}/tag"), "duplicate inbound tag"));
            }
            if listener.kind == "tun" {
                if !cfg!(feature = "tun") {
                    return Err(error(
                        format!("{p}/type"),
                        "TUN inbound requires tun feature",
                    ));
                }
                if listener.mtu == 0 {
                    listener.mtu = tun_mtu();
                }
                if !listener.interface_name.is_empty() {
                    let name = if cfg!(windows) {
                        listener.interface_name.to_ascii_lowercase()
                    } else {
                        listener.interface_name.clone()
                    };
                    if !tun_names.insert(name) {
                        return Err(error(
                            format!("{p}/interface_name"),
                            "duplicate TUN interface name",
                        ));
                    }
                }
                let v4 = listener
                    .address
                    .iter()
                    .filter(|a| a.addr().is_ipv4())
                    .count();
                if v4 > 1
                    || listener.address.is_empty()
                    || listener
                        .address
                        .iter()
                        .any(|net| net.prefix_len() == 0 || net.addr().is_unspecified())
                {
                    return Err(error(
                        format!("{p}/address"),
                        "expected interface prefix, at most one IPv4 address",
                    ));
                }
                if listener.dns_mode.is_empty() {
                    listener.dns_mode = if listener.auto_route {
                        "hijack"
                    } else {
                        "disabled"
                    }
                    .into();
                }
                if listener.auto_route || listener.dns_mode != "disabled" {
                    if managed {
                        return Err(error(
                            format!("{p}/type"),
                            "only one managed TUN can own the OS network policy",
                        ));
                    }
                    managed = true;
                }
                if listener.auto_redirect && !cfg!(target_os = "linux") {
                    return Err(error(
                        format!("{p}/auto_redirect"),
                        "auto_redirect requires Linux",
                    ));
                }
                if !listener.auto_route
                    && (listener.auto_redirect
                        || listener.strict_route
                        || !listener.route_address.is_empty()
                        || !listener.route_exclude_address.is_empty()
                        || listener.iproute2_rule_index != 0
                        || listener.iproute2_table_index != 0)
                {
                    return Err(error(
                        format!("{p}/auto_route"),
                        "route options require auto_route",
                    ));
                }
                if listener.route_address.iter().any(|net| {
                    !listener
                        .address
                        .iter()
                        .any(|a| a.addr().is_ipv4() == net.addr().is_ipv4())
                }) {
                    return Err(error(
                        format!("{p}/route_address"),
                        "route family has no TUN address",
                    ));
                }
                if !cfg!(target_os = "linux")
                    && (listener.iproute2_table_index != 0 || listener.iproute2_rule_index != 0)
                {
                    return Err(error(
                        format!("{p}/iproute2_table_index"),
                        "Linux routing option on another OS",
                    ));
                }
                if listener.iproute2_table_index == 0 {
                    listener.iproute2_table_index = 2022;
                }
                if listener.iproute2_table_index <= 255 {
                    return Err(error(
                        format!("{p}/iproute2_table_index"),
                        "reserved route table",
                    ));
                }
                if listener.iproute2_rule_index == 0 {
                    listener.iproute2_rule_index = 9000;
                }
                listener.hijack_by_port =
                    listener.dns_mode == "hijack" && listener.dns_address.is_empty();
                if listener.dns_mode == "disabled" && !listener.dns_address.is_empty() {
                    return Err(error(
                        format!("{p}/dns_address"),
                        "DNS addresses require native or hijack mode",
                    ));
                }
                if listener.dns_mode == "hijack" && self.dns.is_none() {
                    return Err(error(
                        format!("{p}/dns_mode"),
                        "DNS hijacking requires a configured resolver",
                    ));
                }
                if listener.dns_mode != "disabled" && listener.dns_address.is_empty() {
                    #[cfg(feature = "tun")]
                    {
                        // Same on-link neighbour as ICMP and the Windows next hop.
                        // Preserve the family order configured by the caller.
                        let first_v6 = listener.address[0].addr().is_ipv6();
                        for v6 in [first_v6, !first_v6] {
                            if let Some(ip) = crate::tun::control_peer(&listener.address, v6) {
                                listener.dns_address.push(ip);
                            }
                        }
                    }
                    if listener.dns_address.is_empty() {
                        return Err(error(
                            format!("{p}/dns_address"),
                            "no usable DNS address in TUN prefix",
                        ));
                    }
                }
                if listener.dns_address.iter().any(|ip| {
                    ip.is_unspecified()
                        || ip.is_multicast()
                        || matches!(ip, IpAddr::V4(v4) if v4.is_broadcast())
                        || listener.address.iter().any(|net| {
                            net.addr() == *ip
                                || matches!((net, ip),
                                (IpNet::V4(v4), IpAddr::V4(addr)) if v4.prefix_len() <= 30
                                    && (*addr == v4.network() || *addr == v4.broadcast()))
                        })
                        || !listener
                            .address
                            .iter()
                            .any(|a| a.addr().is_ipv4() == ip.is_ipv4())
                }) {
                    return Err(error(
                        format!("{p}/dns_address"),
                        "invalid TUN DNS address family or value",
                    ));
                }
                continue;
            }
            let udp = listener.kind == "hysteria2";
            #[cfg(not(target_os = "linux"))]
            if udp
                && (listener.udp_sockets.is_some()
                    || listener.udp_receive_thread.is_some()
                    || listener.udp_receive_buffer_size.is_some()
                    || listener.udp_send_buffer_size.is_some())
            {
                return Err(error(&p, "Hysteria2 UDP socket options require Linux"));
            }
            if udp && !cfg!(feature = "hysteria2-inbound") {
                return Err(error(
                    format!("{p}/type"),
                    "Hysteria2 inbound requires hysteria2-inbound feature",
                ));
            }
            if listener.listen_port != 0
                && sockets.iter().any(|(is_udp, addr): &(bool, SocketAddr)| {
                    let addr_ip = addr.ip();
                    let ip = listener.listen;
                    let wildcard = (addr_ip.is_unspecified() || ip.is_unspecified())
                        && (ip.is_ipv6() == addr_ip.is_ipv6()
                            || (ip.is_ipv6() && ip.is_unspecified())
                            || (addr_ip.is_ipv6() && addr_ip.is_unspecified()));
                    *is_udp == udp
                        && addr.port() == listener.listen_port
                        && (addr_ip == ip || wildcard)
                })
            {
                return Err(error(format!("{p}/listen_port"), "conflicting listener"));
            }
            sockets.push((udp, listener.addr()));
            #[cfg(feature = "vless-inbound")]
            if listener.kind == "vless" {
                if listener.tls.reality.is_some() {
                    let server = listener.reality_server().map_err(|_| {
                        error(
                            format!("{p}/tls/reality"),
                            "invalid REALITY server configuration",
                        )
                    })?;
                    listener.vless_reality = Some(Arc::new(server));
                }
                let mut ids = Vec::with_capacity(listener.users.len());
                for (u, user) in listener.users.iter().enumerate() {
                    if (listener.tls.reality.is_some() && user.flow != "xtls-rprx-vision")
                        || (listener.tls.reality.is_none() && !user.flow.is_empty())
                    {
                        return Err(error(
                            format!("{p}/users/{u}/flow"),
                            "Vision flow requires REALITY on every user",
                        ));
                    }
                    let id = crate::vless::parse_uuid(&user.uuid)
                        .map_err(|_| error(format!("{p}/users/{u}/uuid"), "invalid UUID"))?;
                    ids.push(id);
                }
                listener.vless_users = ids.into();
            }
            #[cfg(feature = "hysteria2-inbound")]
            if udp {
                listener.tls.load(base, &format!("{p}/tls"), true)?;
                let server = listener.hy_server().map_err(|_| {
                    error(
                        format!("{p}/tls"),
                        "invalid Hysteria2 certificate, key or credentials",
                    )
                })?;
                self.hy_servers
                    .insert(listener.tag.clone(), Arc::new(server));
            }
        }
        if self.outbounds.is_empty() {
            self.outbounds.push(Outbound {
                kind: "direct".into(),
                tag: "direct".into(),
                ..Outbound::default()
            });
        }
        for (i, out) in self.outbounds.iter_mut().enumerate() {
            let p = format!("$/outbounds/{i}");
            if out.tag.is_empty() {
                out.tag = i.to_string();
            }
            if self.indices.insert(out.tag.clone(), i).is_some() {
                return Err(error(format!("{p}/tag"), "duplicate outbound tag"));
            }
            for (field, raw, dest) in [
                (
                    "connect_timeout",
                    &out.connect_timeout,
                    &mut out.tcp_options.connect,
                ),
                (
                    "tcp_keep_alive",
                    &out.tcp_keep_alive,
                    &mut out.tcp_options.idle,
                ),
                (
                    "tcp_keep_alive_interval",
                    &out.tcp_keep_alive_interval,
                    &mut out.tcp_options.interval,
                ),
            ] {
                *dest = crate::urltest::duration(raw, *dest)
                    .ok_or_else(|| error(format!("{p}/{field}"), "invalid socket duration"))?;
                if field != "connect_timeout" && dest.as_secs() == 0 {
                    return Err(error(
                        format!("{p}/{field}"),
                        "TCP keepalive requires at least one second",
                    ));
                }
            }
            if !out.server.is_empty() {
                out.server_ip = out.server.parse().ok();
            }
            if !out.server.is_empty()
                && out.server_ip.is_none()
                && !crate::wire::valid_name(&out.server)
            {
                return Err(error(format!("{p}/server"), "expected IP or hostname"));
            }
            if out.kind == "urltest" {
                out.url_test = Some(Arc::new(crate::urltest::Settings::new(out, &p)?));
            }
            if out.kind == "vless" {
                let user = crate::vless::parse_uuid(&out.uuid)
                    .map_err(|_| error(format!("{p}/uuid"), "invalid UUID"))?;
                let mut reality = None;
                if out.tls.reality.is_some() {
                    if out.flow != "xtls-rprx-vision" {
                        return Err(error(format!("{p}/flow"), "expected Vision flow"));
                    }
                    if out.packet_encoding.as_deref() == Some("") {
                        return Err(error(
                            format!("{p}/packet_encoding"),
                            "Vision UDP requires XUDP",
                        ));
                    }
                    reality = Some(out.reality().map_err(|_| {
                        error(format!("{p}/tls/reality"), "invalid REALITY settings")
                    })?);
                } else if !out.flow.is_empty() || out.packet_encoding.as_deref() == Some("xudp") {
                    return Err(error(
                        format!("{p}/tls"),
                        "REALITY TLS required for Vision/XUDP",
                    ));
                } else if out.packet_encoding.is_none() && out.network != "tcp" {
                    return Err(error(
                        format!("{p}/packet_encoding"),
                        "default XUDP unavailable; explicit legacy encoding or TCP-only required",
                    ));
                }
                out.vless = Some(Arc::new(VlessClient { user, reality }));
            }
            if out.kind == "hysteria2" {
                #[cfg(not(target_os = "linux"))]
                if out.udp_receive_buffer_size.is_some() {
                    return Err(error(
                        format!("{p}/udp_receive_buffer_size"),
                        "Hysteria2 UDP socket options require Linux",
                    ));
                }
                out.tls.load(base, &format!("{p}/tls"), false)?;
                let client = out.hy_client().map_err(|_| {
                    error(format!("{p}/tls"), "invalid Hysteria2 TLS or credentials")
                })?;
                self.hy_clients.insert(out.tag.clone(), Arc::new(client));
            }
            if out.kind == "socks"
                && (out.username.len() > 255
                    || out.password.len() > 255
                    || (out.username.is_empty() != out.password.is_empty()))
            {
                return Err(error(format!("{p}/username"), "invalid SOCKS5 credentials"));
            }
        }
        if let Some(dns) = &mut self.dns {
            let dns = Arc::make_mut(dns);
            dns.validate(&self.indices, base)?;
            dns.inherit_bootstrap(self.route.default_domain_resolver.as_ref());
        }
        let check_resolver = |r: &ResolverRef, p: String| {
            if self.dns.as_ref().is_some_and(|dns| dns.has_server(r.tag())) {
                Ok(())
            } else {
                Err(error(p, "unknown DNS resolver"))
            }
        };
        if let Some(r) = &self.route.default_domain_resolver {
            check_resolver(r, "$/route/default_domain_resolver".into())?;
        }
        for (i, out) in self.outbounds.iter().enumerate() {
            if let Some(r) = &out.domain_resolver {
                check_resolver(r, format!("$/outbounds/{i}/domain_resolver"))?;
            }
            if !out.server.is_empty()
                && out.server_ip.is_none()
                && self.dns.is_some()
                && out.domain_resolver.is_none()
                && self.route.default_domain_resolver.is_none()
            {
                return Err(error(
                    format!("$/outbounds/{i}/domain_resolver"),
                    "hostname endpoint requires an explicit bootstrap DNS resolver",
                ));
            }
            for (j, tag) in out.outbounds.iter().enumerate() {
                let Some(&member_index) = self.indices.get(tag) else {
                    return Err(error(
                        format!("$/outbounds/{i}/outbounds/{j}"),
                        "unknown outbound",
                    ));
                };
                if out.kind == "urltest" {
                    let member = &self.outbounds[member_index];
                    if matches!(member.kind.as_str(), "urltest" | "selector" | "block")
                        || member.network == "udp"
                    {
                        return Err(error(
                            format!("$/outbounds/{i}/outbounds/{j}"),
                            "probe requires a concrete TCP-capable outbound",
                        ));
                    }
                }
            }
            if out.kind == "urltest" {
                let path = format!("$/outbounds/{i}");
                for (member, r) in &out.probe_domain_resolvers {
                    if !out.outbounds.contains(member)
                        || !self.dns.as_ref().is_some_and(|d| d.has_server(&r.server))
                    {
                        return Err(error(
                            format!("{path}/probe_domain_resolvers"),
                            "unknown probe member or DNS server",
                        ));
                    }
                }
            }
            if !out.default.is_empty() && !out.outbounds.contains(&out.default) {
                return Err(error(
                    format!("$/outbounds/{i}/default"),
                    "not a selector member",
                ));
            }
        }
        crate::dns::validate_paths(self)?;
        if self.route.default.is_empty() {
            self.route.default.clone_from(&self.outbounds[0].tag);
        }
        if !self.indices.contains_key(&self.route.default) {
            return Err(error("$/route/final", "unknown outbound"));
        }
        let mut set_tags = HashSet::new();
        for (i, spec) in self.route.rule_set.iter_mut().enumerate() {
            let p = format!("$/route/rule_set/{i}");
            if !set_tags.insert(spec.tag.clone()) {
                return Err(error(format!("{p}/tag"), "duplicate rule-set tag"));
            }
            spec.validate(base, self.route.cache_path.as_deref(), &self.indices, &p)?;
        }
        for (i, rule) in self.route.rules.iter_mut().enumerate() {
            let p = format!("$/route/rules/{i}");
            if rule.action != "resolve" && (!rule.server.is_empty() || !rule.strategy.is_empty()) {
                return Err(error(
                    format!("{p}/action"),
                    "DNS lookup options require resolve",
                ));
            }
            if !rule.server.is_empty()
                && !self
                    .dns
                    .as_ref()
                    .is_some_and(|d| d.has_server(&rule.server))
            {
                return Err(error(format!("{p}/server"), "unknown DNS server"));
            }
            if matches!(rule.action.as_str(), "hijack-dns" | "resolve") && self.dns.is_none() {
                return Err(error(format!("{p}/action"), "DNS configuration required"));
            }
            if matches!(
                rule.action.as_str(),
                "reject" | "hijack-dns" | "resolve" | "sniff"
            ) {
                if !rule.outbound.is_empty() {
                    return Err(error(
                        format!("{p}/outbound"),
                        "this action has no outbound",
                    ));
                }
            } else if !self.indices.contains_key(&rule.outbound) {
                return Err(error(
                    format!("{p}/outbound"),
                    "unknown or missing outbound",
                ));
            }
            rule.compile(&p, &inbound_tags, &set_tags)?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod schema_tests {
    use super::{ConfigSchema, SCHEMA};
    use serde_json::{Value, json};

    #[test]
    fn management_listener_accepts_integer_notations_without_truncating_ports() {
        for port in [
            "8000", "8000.0", "8e3", "0", "-1", "0.5", "8000.01", "65536",
        ] {
            let text = format!(
                r#"{{"services":[{{"type":"api","listen":"::1","listen_port":{port},"secret":"test"}}]}}"#
            );
            let result = super::Config::parse_document(&text);
            if matches!(port, "8000" | "8000.0" | "8e3") {
                assert_eq!(result.unwrap().0.api_listener().unwrap().port(), 8000);
            } else {
                assert!(result.is_err(), "{port}");
            }
        }
    }

    #[test]
    fn management_listener_conflicts_with_tcp_but_not_dynamic_ports() {
        for (listen, port, clash) in [
            ("127.0.0.1", 8000, true),
            ("0.0.0.0", 8000, true),
            ("127.0.0.1", 0, false),
            ("127.0.0.2", 8000, false),
            ("::1", 8000, false),
        ] {
            let config = json!({
                "inbounds":[{"type":"mixed","listen":listen,"listen_port":port}],
                "services":[{"type":"api","listen":"127.0.0.1","listen_port":8000.0,"secret":"test"}]
            });
            let result = super::Config::parse(&config.to_string());
            if clash {
                assert_eq!(
                    result.err().expect("expected conflict").path,
                    "$/inbounds/0/listen_port"
                );
            } else {
                result.unwrap();
            }
        }
    }

    #[test]
    fn dns_transport_names_allow_one_root_label_only() {
        for (host, valid) in [
            ("dns.test", true),
            ("dns.test.", true),
            ("dns..test", false),
            ("dns.test..", false),
            ("dns.test...", false),
        ] {
            let text = json!({"dns":{"servers":[
                {"type":"udp","server":host,"domain_resolver":"boot"},
                {"type":"local","tag":"boot"}
            ]}})
            .to_string();
            assert_eq!(super::Config::parse(&text).is_ok(), valid, "{host}");
            assert_eq!(
                super::Config::parse_document(&text).is_ok(),
                valid,
                "{host}"
            );
        }
    }

    #[cfg(all(feature = "hysteria2-inbound", target_os = "linux"))]
    #[test]
    fn dedicated_receive_is_automatic_only_on_a_multiqueue_server() {
        use super::Optimisation::{Client, Server};
        for (profile, workers, sockets, requested, expected) in [
            (Client, 8, None, None, (1, false)),
            (Client, 8, Some(4), None, (4, false)),
            (Server, 1, None, None, (1, false)),
            (Server, 3, Some(4), None, (4, false)),
            (Server, 4, Some(2), None, (2, false)),
            (Server, 4, None, None, (4, true)),
            (Server, 8, None, Some(false), (4, false)),
            (Server, 3, Some(4), Some(true), (4, true)),
            (Client, 1, None, Some(true), (1, true)),
        ] {
            assert_eq!(
                profile.hysteria_socket_plan(workers, sockets, requested),
                expected
            );
        }
    }

    #[cfg(feature = "tun")]
    #[test]
    fn tun_dns_uses_a_free_on_link_address() {
        let parse = |addresses: &[&str]| {
            let config =
                json!({"inbounds":[{"type":"tun","dns_mode":"native","address":addresses}]});
            super::Config::parse(&config.to_string()).map(|cfg| {
                cfg.inbounds[0]
                    .dns_address
                    .iter()
                    .map(ToString::to_string)
                    .collect::<Vec<_>>()
            })
        };
        for (prefix, dns) in [
            ("192.0.2.1/30", "192.0.2.2"),
            ("192.0.2.2/30", "192.0.2.1"),
            ("192.0.2.0/31", "192.0.2.1"),
            ("192.0.2.1/31", "192.0.2.0"),
            ("2001:db8::/64", "2001:db8::1"),
            ("2001:db8::2/126", "2001:db8::3"),
            ("2001:db8::3/126", "2001:db8::2"),
            ("2001:db8::/127", "2001:db8::1"),
            ("2001:db8::1/127", "2001:db8::"),
        ] {
            assert_eq!(parse(&[prefix]).unwrap(), [dns], "{prefix}");
        }
        assert_eq!(
            parse(&["2001:db8::1/126", "2001:db8::2/128", "192.0.2.2/30"]).unwrap(),
            ["2001:db8::3", "192.0.2.1"]
        );
        assert_eq!(
            parse(&["192.0.2.2/32", "2001:db8::2/126"]).unwrap(),
            ["2001:db8::3"]
        );
        for addresses in [
            &["192.0.2.1/32"][..],
            &["2001:db8::1/128"],
            &["2001:db8::/127", "2001:db8::1/127"],
        ] {
            let error = parse(addresses).unwrap_err();
            assert_eq!(error.path, "$/inbounds/0/dns_address");
            assert!(error.message.contains("no usable DNS"));
        }
    }

    #[cfg(feature = "tun")]
    #[test]
    fn explicit_tun_dns_may_be_off_link_but_must_be_usable() {
        for (dns, ok) in [
            ("192.0.2.0", false),
            ("192.0.2.1", true),
            ("192.0.2.2", false),
            ("192.0.2.3", false),
            ("255.255.255.255", false),
            ("198.51.100.10", true),
        ] {
            let config = json!({"inbounds":[{"type":"tun","dns_mode":"native",
                "address":"192.0.2.2/30", "dns_address":dns}]});
            assert_eq!(
                super::Config::parse(&config.to_string()).is_ok(),
                ok,
                "{dns}"
            );
        }
    }

    #[test]
    fn no_tcp_stack_selector_in_native_configuration() {
        let mut config = json!({
            "inbounds":[{"type":"tun","address":["192.0.2.1/32","2001:db8::1/128"]}],
            "outbounds":[{"type":"direct"}]
        });
        assert!(ConfigSchema::validate(&config).is_ok());
        #[cfg(feature = "tun")]
        super::Config::parse(&config.to_string()).unwrap();
        for value in ["system", "smoltcp", "native", ""] {
            config["inbounds"][0]["stack"] = json!(value);
            assert!(ConfigSchema::validate(&config).is_err());
            let err = super::Config::parse(&config.to_string()).err().unwrap();
            assert_eq!(err.path, "$/inbounds/0/stack");
            assert!(err.message.contains("remove stack"));
        }
    }

    #[test]
    fn compiled_schema_matches_runtime_validator() {
        let schema: Value = serde_json::from_str(SCHEMA).unwrap();
        let runtime = jsonschema::validator_for(&schema).unwrap();
        let check = |value: &Value, valid: bool| {
            assert_eq!(runtime.is_valid(value), valid);
            assert_eq!(ConfigSchema::validate(value).is_ok(), valid);
        };

        // Exercise the same recursive references and conditional keywords
        // used by embedded applications and by the CLI.
        for fixture in [
            include_str!("../tests/fixtures/profiles/role.json"),
            include_str!("../tests/fixtures/profiles/legacy.json"),
            include_str!("../tests/fixtures/profiles/legacy-hy2.json"),
        ] {
            let mut value: Value = serde_json::from_str(fixture).unwrap();
            check(&value, false);
            let tun = value["inbounds"]
                .as_array_mut()
                .unwrap()
                .iter_mut()
                .find(|i| i["type"] == "tun")
                .unwrap();
            assert_eq!(
                tun.as_object_mut().unwrap().remove("stack"),
                Some(json!("system"))
            );
            check(&value, true);
            value["outbounds"][0]["unknown"] = json!(true);
            check(&value, false);
        }
        let mut rule = json!({"network":"tcp"});
        for _ in 0..6 {
            rule = json!({"type":"logical","mode":"and","rules":[rule]});
        }
        let mut config = json!({"route":{"rules":[rule]}});
        check(&config, true);
        config["route"]["rules"][0]["rules"][0]["mode"] = json!("invalid");
        check(&config, false);
        for value in [
            json!({"inbounds":[{"type":"socks","listen_port":65536}]}),
            json!({"outbounds":[{"type":"selector","outbounds":["a","a"]}]}),
            json!({"optimisation":"invalid"}),
            json!({"dns":{"rules":[]}}),
        ] {
            check(&value, false);
        }
    }
}
