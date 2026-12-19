use super::{ClientTls, Condition, Endpoint, Ipv4Net};
use crate::Mode;
pub use crate::dns::FakeIpMigration;
pub use hickory_proto::rr::RecordType;
use std::time::Duration;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Strategy {
    #[default]
    Default,
    Ipv4Only,
    Ipv6Only,
    PreferIpv4,
    PreferIpv6,
}

/// Reference to a configured DNS server with an optional strategy override.
#[derive(Clone, PartialEq, Eq)]
pub struct Resolver {
    pub server: String,
    pub strategy: Strategy,
}

impl Resolver {
    pub fn new(server: impl Into<String>) -> Self {
        Self {
            server: server.into(),
            strategy: Strategy::Default,
        }
    }
    pub(crate) fn tag(&self) -> &str {
        &self.server
    }
}

#[derive(Clone)]
pub struct DnsEndpoint {
    pub endpoint: Endpoint,
    pub detour: Option<String>,
    pub resolver: Option<Resolver>,
}

impl DnsEndpoint {
    pub fn new(endpoint: impl Into<Endpoint>) -> Self {
        Self {
            endpoint: endpoint.into(),
            detour: None,
            resolver: None,
        }
    }
}

#[derive(Clone)]
pub enum DnsServer {
    Local,
    Udp(DnsEndpoint),
    Tcp(DnsEndpoint),
    Tls(DnsEndpoint, ClientTls),
    Https {
        server: DnsEndpoint,
        tls: ClientTls,
        path: String,
    },
    FakeIp {
        range: Ipv4Net,
        migration: FakeIpMigration,
    },
}

#[derive(Clone, Default, PartialEq)]
pub struct DnsMatch {
    pub domains: Vec<String>,
    pub domain_suffixes: Vec<String>,
    pub domain_regex: Vec<String>,
    pub query_types: Vec<RecordType>,
    pub mode: Option<Mode>,
}

#[derive(Clone, PartialEq)]
pub enum DnsAction {
    Route(String),
    /// Return a successful response with no answers.
    NoData,
}

#[derive(Clone)]
pub struct DnsRule {
    pub when: Condition<DnsMatch>,
    pub action: DnsAction,
}

impl DnsRule {
    pub fn new(when: impl Into<Condition<DnsMatch>>, action: DnsAction) -> Self {
        Self {
            when: when.into(),
            action,
        }
    }
}

#[derive(Clone, Default)]
pub struct Dns {
    pub servers: Vec<(String, DnsServer)>,
    pub rules: Vec<DnsRule>,
    /// An empty default selects the first server.
    pub default: String,
    pub direct_mode_server: String,
    pub strategy: Strategy,
    pub disable_cache: bool,
    /// Serve stale answers while refreshing. Zero selects three days.
    pub optimistic: Option<Duration>,
}

impl Dns {
    pub fn server(mut self, tag: impl Into<String>, server: DnsServer) -> Self {
        self.servers.push((tag.into(), server));
        self
    }
}
