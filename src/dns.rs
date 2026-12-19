//! DNS transports have explicit egress. Selection and cache entries belong to
//! one configuration snapshot and never fall back to the OS resolver.
mod cache;
mod fakeip;
pub(crate) use cache::Refresh;
mod transport;
#[cfg(feature = "fakeip")]
use hickory_proto::rr::{Record, rdata::A};
use ipnet::Ipv4Net;
use std::sync::Arc;

use std::collections::{HashMap, HashSet};
use std::future::Future;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::Duration;

use crate::{
    config::check_count,
    options::{self as opt, Condition, DnsAction, DnsMatch, DnsServer},
};
pub use fakeip::Migration as FakeIpMigration;
use hickory_proto::{
    op::{Message, MessageType, OpCode, Query, ResponseCode},
    rr::{DNSClass, Name, RData, RecordType},
};
use tokio_rustls::rustls::pki_types::ServerName;

use crate::{config::ConfigError, engine::Stream, wire::invalid};

pub(crate) trait DnsDial: Sync {
    fn epoch(&self) -> u64 {
        0
    }
    fn refresh(&self, _refresh: Refresh) -> bool {
        false
    }
    fn physical_servers(
        &self,
        _question: &str,
        _raw: bool,
    ) -> impl Future<Output = io::Result<Option<Vec<crate::platform::NameServer>>>> + Send {
        async { Ok(None) }
    }
    fn bootstrap<'a>(
        &'a self,
        _name: &'a str,
        _reference: &'a crate::config::ResolverRef,
    ) -> futures_util::future::BoxFuture<'a, io::Result<Vec<IpAddr>>> {
        Box::pin(async { Err(invalid("DNS bootstrap unavailable")) })
    }
    fn tcp<'a>(
        &'a self,
        destination: SocketAddr,
        detour: Option<&'a str>,
        until: tokio::time::Instant,
    ) -> impl Future<Output = io::Result<Stream>> + Send + 'a;
    fn udp<'a>(
        &'a self,
        destination: SocketAddr,
        detour: Option<&'a str>,
        request: &'a [u8],
        until: tokio::time::Instant,
    ) -> impl Future<Output = io::Result<Vec<u8>>> + Send + 'a;
}

#[derive(Clone, PartialEq, Default)]
pub(crate) struct DnsConfig {
    stale_window: Duration,
    servers: Vec<Server>,
    indices: HashMap<String, usize>,
    direct_mode_server: String,
    rules: Vec<DnsRule>,
    default: String,
    strategy: opt::Strategy,
    disable_cache: bool,
    cache_path: Option<PathBuf>,
}

#[derive(Clone, Copy, PartialEq, Eq, Default)]
enum Transport {
    #[default]
    Local,
    Udp,
    Tcp,
    Tls,
    Https,
    FakeIp,
}

#[derive(Clone, PartialEq, Default)]
struct Server {
    kind: Transport,
    tag: String,
    server: String,
    ip: Option<IpAddr>,
    domain_resolver: Option<crate::config::ResolverRef>,
    inet4_range: Option<Ipv4Net>,
    migration: fakeip::Migration,
    server_port: u16,
    detour: String,
    tls: DnsTls,
    path: String,
}

impl Server {
    fn prepare(tag: String, input: DnsServer, base: &Path, p: &str) -> Result<Self, ConfigError> {
        let mut server = Self {
            tag,
            ..Self::default()
        };
        let (kind, remote, tls) = match input {
            DnsServer::Local => {
                server.kind = Transport::Local;
                return Ok(server);
            }
            DnsServer::FakeIp { range, migration } => {
                server.kind = Transport::FakeIp;
                server.inet4_range = Some(range);
                server.migration = migration;
                return Ok(server);
            }
            DnsServer::Tcp(remote) => (Transport::Tcp, remote, None),
            DnsServer::Udp(remote) => (Transport::Udp, remote, None),
            DnsServer::Tls(remote, tls) => (Transport::Tls, remote, Some(tls)),
            DnsServer::Https {
                server: remote,
                tls,
                path,
            } => {
                server.path = path;
                (Transport::Https, remote, Some(tls))
            }
        };
        server.kind = kind;
        server.server = remote.endpoint.host;
        server.server_port = remote.endpoint.port;
        server.domain_resolver = remote.resolver;
        server.detour = remote.detour.unwrap_or_default();
        if let Some(tls) = tls {
            server.tls.server_name = tls.server_name;
            if let Some(pem) = tls.certificate {
                server
                    .tls
                    .certificate
                    .push(crate::config::load_pem(pem, base, p, "certificate")?);
            }
        }
        Ok(server)
    }
}

#[derive(Clone, Default)]
struct DnsTls {
    server_name: String,
    certificate: Vec<String>,
    prepared: Option<(ServerName<'static>, tokio_rustls::TlsConnector)>,
}

impl PartialEq for DnsTls {
    fn eq(&self, other: &Self) -> bool {
        // The connector is derived from these values and the server kind.
        self.server_name == other.server_name && self.certificate == other.certificate
    }
}

#[derive(Clone, PartialEq)]
struct DnsRule {
    when: Condition<DnsPredicate>,
    action: DnsAction,
}

#[derive(Clone, PartialEq)]
struct DnsPredicate {
    criteria: DnsMatch,
    patterns: Option<Patterns>,
}

#[derive(Clone)]
struct Patterns(regex::RegexSet);
impl PartialEq for Patterns {
    fn eq(&self, other: &Self) -> bool {
        self.0.patterns() == other.0.patterns()
    }
}
fn config_error(path: String, message: &'static str) -> ConfigError {
    ConfigError { path, message }
}
/// Selectors and DNS detours belong to the same graph. Check all alternatives
/// with an explicit stack, including configurations without DNS.
pub(crate) fn validate_paths(cfg: &crate::Config) -> Result<(), ConfigError> {
    let n = cfg.outbounds.len();
    let dns = cfg.dns.as_deref();
    let mut edges = vec![Vec::new(); n + dns.map_or(0, |d| d.servers.len())];
    for (i, out) in cfg.outbounds.iter().enumerate() {
        edges[i].extend(out.outbounds.iter().map(|member| cfg.indices[member]));
        if let Some(dns) = dns
            && !out.server.is_empty()
            && out.server_ip.is_none()
            && let Some(r) = out
                .domain_resolver
                .as_ref()
                .or(cfg.route.default_domain_resolver.as_ref())
        {
            // Outbound and default resolver references were validated together.
            edges[i].push(n + dns.indices[r.tag()]);
        }
    }
    let mut direct = None;
    if let Some(dns) = dns {
        if !dns.direct_mode_server.is_empty() {
            let index = dns.indices.get(&dns.direct_mode_server).ok_or_else(|| {
                config_error(
                    "$/dns/direct_mode_server".into(),
                    "unknown Direct mode DNS server",
                )
            })?;
            direct = Some(n + index);
        }
        for (i, server) in dns.servers.iter().enumerate() {
            if !server.detour.is_empty() {
                edges[n + i].push(cfg.indices[&server.detour]);
            }
            let needs_lookup = !server.server.is_empty() && server.ip.is_none();
            if let Some(r) = &server.domain_resolver {
                let index = dns.indices.get(r.tag()).ok_or_else(|| {
                    config_error(
                        format!("$/dns/servers/{i}/domain_resolver"),
                        "unknown bootstrap DNS server",
                    )
                })?;
                if needs_lookup {
                    edges[n + i].push(n + index);
                }
            } else if needs_lookup {
                return Err(config_error(
                    format!("$/dns/servers/{i}/domain_resolver"),
                    "DNS server hostname requires a bootstrap resolver",
                ));
            }
        }
    }

    // Only edges pointing at resolvers change in Direct mode.
    let mut marks = vec![0; edges.len()];
    let mut stack = Vec::new();
    for redirect in std::iter::once(None).chain(direct.map(Some)) {
        marks.fill(0);
        for start in 0..edges.len() {
            if marks[start] != 0 || edges[start].is_empty() {
                continue;
            }
            stack.push((start, 0));
            marks[start] = 1;
            while let Some((node, idx)) = stack.last_mut() {
                let Some(&child) = edges[*node].get(*idx) else {
                    marks[*node] = 2;
                    stack.pop();
                    continue;
                };
                *idx += 1;
                let next = if child >= n {
                    redirect.unwrap_or(child)
                } else {
                    child
                };
                match marks[next] {
                    0 => {
                        marks[next] = 1;
                        stack.push((next, 0));
                    }
                    1 if next < n && *node < n => {
                        return Err(config_error(
                            format!("$/outbounds/{next}/outbounds"),
                            "selector cycle",
                        ));
                    }
                    1 => {
                        let path = if *node < n {
                            format!("$/outbounds/{node}")
                        } else {
                            format!("$/dns/servers/{}", *node - n)
                        };
                        return Err(config_error(path, "DNS bootstrap/detour cycle"));
                    }
                    _ => {}
                }
            }
        }
    }
    Ok(())
}

impl DnsConfig {
    pub fn system() -> Self {
        Self {
            default: "local".into(),
            indices: [("local".into(), 0)].into(),
            servers: vec![Server {
                kind: Transport::Local,
                tag: "local".into(),
                server_port: 53,
                ..Server::default()
            }],
            ..Self::default()
        }
    }

    pub(crate) fn prepare(options: opt::Dns, base: &Path) -> Result<Self, ConfigError> {
        check_count("$/dns/servers", options.servers.len(), 128)?;
        check_count("$/dns/rules", options.rules.len(), 1024)?;
        if options.disable_cache && options.optimistic.is_some() {
            return Err(config_error(
                "$/dns/optimistic/enabled".into(),
                "optimistic conflicts with disable_cache",
            ));
        }
        let stale_window = match options.optimistic {
            None => Duration::ZERO,
            Some(timeout) if timeout.is_zero() => Duration::from_secs(3 * 86400),
            Some(timeout) if timeout <= Duration::from_secs(31_536_000) => timeout,
            _ => {
                return Err(config_error(
                    "$/dns/optimistic/timeout".into(),
                    "invalid cache duration",
                ));
            }
        };
        let rules = options
            .rules
            .into_iter()
            .enumerate()
            .map(|(i, rule)| {
                let when =
                    rule.when
                        .compile(&format!("$/dns/rules/{i}"), 128, &DnsPredicate::prepare)?;
                Ok(DnsRule {
                    when,
                    action: rule.action,
                })
            })
            .collect::<Result<_, ConfigError>>()?;
        Ok(Self {
            servers: options
                .servers
                .into_iter()
                .enumerate()
                .map(|(i, (tag, server))| {
                    Server::prepare(tag, server, base, &format!("$/dns/servers/{i}"))
                })
                .collect::<Result<_, _>>()?,
            rules,
            stale_window,
            direct_mode_server: options.direct_mode_server,
            default: options.default,
            strategy: options.strategy,
            disable_cache: options.disable_cache,
            ..Self::default()
        })
    }

    pub(crate) fn has_server(&self, tag: &str) -> bool {
        self.indices.contains_key(tag)
    }
    pub(crate) fn configure_cache(&mut self, path: Option<PathBuf>) {
        self.cache_path = path;
    }
    pub(crate) fn inherit_bootstrap(&mut self, default: Option<&crate::config::ResolverRef>) {
        for s in &mut self.servers {
            if !s.server.is_empty() && s.ip.is_none() && s.domain_resolver.is_none() {
                s.domain_resolver = default.cloned();
            }
        }
    }
    pub(crate) fn fake_identity(&self) -> Option<(Ipv4Net, &Path, &fakeip::Migration)> {
        let server = self.servers.iter().find(|s| s.inet4_range.is_some())?;
        Some((
            server.inet4_range?,
            self.cache_path.as_deref()?,
            &server.migration,
        ))
    }

    pub(crate) fn validate(
        &mut self,
        outbounds: &HashMap<String, usize>,
    ) -> Result<(), ConfigError> {
        self.indices.clear();
        let mut fake = false;
        for (i, s) in self.servers.iter_mut().enumerate() {
            let p = format!("$/dns/servers/{i}");
            if s.tag.is_empty() {
                s.tag = i.to_string();
            }
            if self.indices.insert(s.tag.clone(), i).is_some() {
                return Err(config_error(format!("{p}/tag"), "duplicate DNS server tag"));
            }
            if s.kind == Transport::FakeIp {
                if !cfg!(feature = "fakeip") {
                    return Err(config_error(
                        format!("{p}/type"),
                        "FakeIP requires fakeip feature",
                    ));
                }
                if fake {
                    return Err(config_error(
                        format!("{p}/type"),
                        "only one IPv4 FakeIP pool is supported",
                    ));
                }
                fake = true;
                if self.cache_path.is_none() {
                    return Err(config_error(
                        format!("{p}/type"),
                        "FakeIP requires persistent cache with store_fakeip",
                    ));
                }
                let pool = s.inet4_range.ok_or_else(|| {
                    config_error(format!("{p}/inet4_range"), "FakeIP requires IPv4 pool")
                })?;
                if pool.prefix_len() > 30 || pool.prefix_len() < 8 || pool.addr() != pool.network()
                {
                    return Err(config_error(
                        format!("{p}/inet4_range"),
                        "expected aligned IPv4 prefix /8 through /30",
                    ));
                }
                s.migration.validate(pool, &p)?;
                continue;
            }
            s.ip = s.server.parse().ok();
            if s.kind != Transport::Local && s.ip.is_none() && !crate::wire::valid_name(&s.server) {
                return Err(config_error(
                    format!("{p}/server"),
                    "invalid DNS transport host",
                ));
            }
            if !s.detour.is_empty() && !outbounds.contains_key(&s.detour) {
                return Err(config_error(format!("{p}/detour"), "unknown DNS outbound"));
            }
            if s.server_port == 0 {
                s.server_port = match s.kind {
                    Transport::Https => 443,
                    Transport::Tls => 853,
                    _ => 53,
                };
            }
            if matches!(s.kind, Transport::Tls | Transport::Https) {
                if s.tls.server_name.is_empty() {
                    s.tls.server_name = s.server.to_string();
                }
                let name = ServerName::try_from(s.tls.server_name.clone()).map_err(|_| {
                    config_error(format!("{p}/tls/server_name"), "invalid TLS server name")
                })?;
                let client = s.tls.client(s.kind == Transport::Https).map_err(|_| {
                    config_error(format!("{p}/tls/certificate"), "invalid DNS trust anchors")
                })?;
                s.tls.prepared = Some((name, client));
            }
            if s.kind == Transport::Https
                && (!s.path.starts_with('/')
                    || s.path.starts_with("//")
                    || s.path.parse::<hyper::http::uri::PathAndQuery>().is_err())
            {
                return Err(config_error(
                    format!("{p}/path"),
                    "invalid DNS-over-HTTPS path",
                ));
            }
        }
        if self.default.is_empty() {
            self.default = self
                .servers
                .first()
                .ok_or_else(|| {
                    config_error("$/dns/servers".into(), "at least one DNS server required")
                })?
                .tag
                .clone();
        }
        if !self.has_server(&self.default) {
            return Err(config_error("$/dns/final".into(), "unknown DNS server"));
        }
        for (i, rule) in self.rules.iter().enumerate() {
            if let DnsAction::Route(server) = &rule.action
                && !self.indices.contains_key(server)
            {
                return Err(config_error(
                    format!("$/dns/rules/{i}/server"),
                    "unknown DNS server",
                ));
            }
        }
        Ok(())
    }
}

impl DnsPredicate {
    fn prepare(mut criteria: DnsMatch, p: &str) -> Result<Self, ConfigError> {
        check_count(format!("{p}/query_type"), criteria.query_types.len(), 256)?;
        check_count(
            format!("{p}/domain_regex"),
            criteria.domain_regex.len(),
            256,
        )?;
        if criteria
            .domain_regex
            .iter()
            .any(|v| v.is_empty() || v.chars().count() > 512)
        {
            return Err(config_error(
                format!("{p}/domain_regex"),
                "invalid DNS regex length",
            ));
        }
        let patterns = if criteria.domain_regex.is_empty() {
            None
        } else {
            Some(Patterns(
                regex::RegexSetBuilder::new(&criteria.domain_regex)
                    .size_limit(128 * 1024)
                    .dfa_size_limit(128 * 1024)
                    .build()
                    .map_err(|_| {
                        config_error(
                            format!("{p}/domain_regex"),
                            "invalid or oversized DNS regular expression",
                        )
                    })?,
            ))
        };
        for (field, values) in [
            ("domain", &mut criteria.domains),
            ("domain_suffix", &mut criteria.domain_suffixes),
        ] {
            check_count(format!("{p}/{field}"), values.len(), 256)?;
            for (j, v) in values.iter_mut().enumerate() {
                v.make_ascii_lowercase();
                let hostname = if field == "domain_suffix" {
                    v.strip_prefix('.').unwrap_or(v)
                } else {
                    v.as_str()
                };
                if !crate::wire::valid_host(hostname) {
                    return Err(config_error(
                        format!("{p}/{field}/{j}"),
                        "invalid DNS rule name",
                    ));
                }
                if v.ends_with('.') {
                    v.pop();
                }
            }
        }
        if criteria == DnsMatch::default() {
            return Err(config_error(p.to_owned(), "empty DNS rule"));
        }
        Ok(Self { criteria, patterns })
    }

    fn matches(&self, name: &str, mode: &str, ty: RecordType) -> bool {
        let c = &self.criteria;
        let domain_match =
            c.domains.is_empty() && c.domain_suffixes.is_empty() && self.patterns.is_none()
                || self.patterns.as_ref().is_some_and(|p| p.0.is_match(name))
                || c.domains.iter().any(|d| d == name)
                || c.domain_suffixes.iter().any(|s| {
                    if s.starts_with('.') {
                        name.ends_with(s)
                    } else {
                        name == s || name.strip_suffix(s).is_some_and(|p| p.ends_with('.'))
                    }
                });
        c.mode.is_none_or(|m| m.as_str().eq_ignore_ascii_case(mode))
            && domain_match
            && (c.query_types.is_empty() || c.query_types.contains(&ty))
    }
}
pub(crate) struct Resolver {
    config: Arc<DnsConfig>,
    max_entries: usize,
    #[cfg(feature = "fakeip")]
    fake: Option<Arc<fakeip::FakeIp>>,
    cache: Mutex<cache::WireCache>,
    #[cfg(windows)]
    physical_transports: transport::PhysicalTransports,
}
impl Resolver {
    pub(crate) fn new(
        config: impl Into<Arc<DnsConfig>>,
        profile: crate::config::Optimisation,
    ) -> io::Result<Self> {
        let config = config.into();
        #[cfg(feature = "fakeip")]
        let fake = config
            .fake_identity()
            .map(|(pool, path, migration)| {
                fakeip::FakeIp::open(path, pool, migration).map(Arc::new)
            })
            .transpose()?;
        Ok(Self {
            config,
            max_entries: match profile {
                crate::config::Optimisation::Client => 1024,
                crate::config::Optimisation::Server => 8192,
            },
            #[cfg(feature = "fakeip")]
            fake,
            cache: Mutex::default(),
            #[cfg(windows)]
            physical_transports: transport::PhysicalTransports::default(),
        })
    }
    pub(crate) async fn reverse(&self, ip: IpAddr) -> io::Result<Option<String>> {
        #[cfg(not(feature = "fakeip"))]
        {
            let _ = ip;
            Ok(None)
        }
        #[cfg(feature = "fakeip")]
        if ip.to_canonical().is_ipv6() {
            return Ok(None);
        }
        #[cfg(feature = "fakeip")]
        match &self.fake {
            Some(store) => store.on_worker(move |store| store.reverse(ip)).await,
            None => Ok(None),
        }
    }
    fn select(
        &self,
        name: &str,
        ty: RecordType,
        explicit: Option<&str>,
        mode: &str,
        inbound_dns: bool,
    ) -> io::Result<Option<usize>> {
        let cfg = &self.config;
        let index = |tag: &str| {
            cfg.indices
                .get(tag)
                .copied()
                .ok_or_else(|| invalid("unknown DNS server"))
        };
        let idx = if let Some(tag) = explicit {
            // Validate the caller's choice even when Direct uses another
            // transport. A misspelled tag must fail consistently in both modes.
            let requested = index(tag)?;
            if mode == "Direct" && !cfg.direct_mode_server.is_empty() {
                index(&cfg.direct_mode_server)?
            } else {
                requested
            }
        } else {
            for rule in &cfg.rules {
                if rule.when.evaluate(&|p| Some(p.matches(name, mode, ty))) != Some(true) {
                    continue;
                }
                let DnsAction::Route(server) = &rule.action else {
                    return Ok(None);
                };
                let candidate = index(server)?;
                if inbound_dns || cfg.servers[candidate].kind != Transport::FakeIp {
                    return Ok(Some(candidate));
                }
            }
            index(&cfg.default)?
        };
        if cfg.servers[idx].kind == Transport::FakeIp && !inbound_dns {
            return Err(invalid("FakeIP cannot resolve an outbound destination"));
        }
        Ok(Some(idx))
    }
    #[cfg(test)]
    pub(crate) async fn lookup(
        &self,
        name: &str,
        explicit_server: Option<&str>,
        mode: &str,
        context_epoch: u64,
        dial: &impl DnsDial,
    ) -> io::Result<Vec<IpAddr>> {
        self.lookup_with_strategy(
            name,
            explicit_server,
            mode,
            context_epoch,
            opt::Strategy::Default,
            dial,
        )
        .await
    }
    pub(crate) async fn lookup_with_strategy(
        &self,
        name: &str,
        explicit_server: Option<&str>,
        mode: &str,
        context_epoch: u64,
        strategy: opt::Strategy,
        dial: &impl DnsDial,
    ) -> io::Result<Vec<IpAddr>> {
        if let Ok(ip) = name.parse() {
            return Ok(vec![ip]);
        }
        if !crate::wire::valid_name(name) {
            return Err(invalid("invalid DNS name"));
        }
        let normalized = name.strip_suffix('.').unwrap_or(name).to_ascii_lowercase();
        let mut name = Name::from_ascii(&normalized).map_err(|_| invalid("invalid DNS name"))?;
        name.set_fqdn(true);
        let cfg = &self.config;
        let lookup = async |ty| {
            let Some(server) = self.select(&normalized, ty, explicit_server, mode, false)? else {
                return Ok(Vec::new());
            };
            self.family(&name, ty, server, context_epoch, dial).await
        };
        let strategy = if strategy == opt::Strategy::Default {
            cfg.strategy
        } else {
            strategy
        };
        let values = match strategy {
            opt::Strategy::Ipv4Only => lookup(RecordType::A).await?,
            opt::Strategy::Ipv6Only => lookup(RecordType::AAAA).await?,
            _ => {
                let (v4, v6) = tokio::join!(lookup(RecordType::A), lookup(RecordType::AAAA));
                let (preferred, other) = if strategy == opt::Strategy::PreferIpv6 {
                    (v6, v4)
                } else {
                    (v4, v6)
                };
                match (preferred, other) {
                    (Ok(mut a), Ok(b)) => {
                        a.extend(b);
                        a
                    }
                    (Ok(a), Err(_)) | (Err(_), Ok(a)) if !a.is_empty() => a,
                    (Err(e), _) | (_, Err(e)) => return Err(e),
                }
            }
        };
        if values.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                "DNS name has no address records",
            ));
        }
        Ok(values)
    }
    pub(crate) async fn exchange(
        &self,
        packet: &[u8],
        mode: &str,
        dial: &impl DnsDial,
    ) -> io::Result<Vec<u8>> {
        self.exchange_packet(packet, mode, dial, false).await
    }
    pub(crate) async fn exchange_udp(
        &self,
        packet: &[u8],
        mode: &str,
        dial: &impl DnsDial,
    ) -> io::Result<Vec<u8>> {
        self.exchange_packet(packet, mode, dial, true).await
    }
    async fn exchange_packet(
        &self,
        packet: &[u8],
        mode: &str,
        dial: &impl DnsDial,
        udp: bool,
    ) -> io::Result<Vec<u8>> {
        if packet.len() > 65535 {
            return Err(invalid("oversize DNS request"));
        }
        let request = Message::from_vec(packet).map_err(|_| invalid("malformed DNS request"))?;
        let [q] = request.queries() else {
            return Err(invalid("DNS requires exactly one question"));
        };
        if request.message_type() != MessageType::Query
            || request.op_code() != OpCode::Query
            || q.query_class() != DNSClass::IN
        {
            return Err(invalid("unsupported DNS question"));
        }
        let name = q
            .name()
            .to_ascii()
            .trim_end_matches('.')
            .to_ascii_lowercase();
        let ty = q.query_type();
        let filtered = (self.config.strategy == opt::Strategy::Ipv4Only && ty == RecordType::AAAA)
            || (self.config.strategy == opt::Strategy::Ipv6Only && ty == RecordType::A);
        let selected = if filtered {
            None
        } else {
            self.select(&name, ty, None, mode, true)?
        };
        let mut reply = if let Some(server) = selected
            && self.config.servers[server].kind != Transport::FakeIp
        {
            self.cached_query(&request, server, dial.epoch(), dial)
                .await?
                .into_reply(request.id())
        } else {
            let mut reply = Message::new();
            reply
                .set_id(request.id())
                .set_message_type(MessageType::Response)
                .set_recursion_desired(request.recursion_desired())
                .set_recursion_available(true)
                .add_query(q.clone());
            #[cfg(feature = "fakeip")]
            if selected.is_some() {
                if ty == RecordType::A {
                    if !crate::wire::valid_host(&name) {
                        return Err(invalid("invalid FakeIP domain"));
                    }
                    let store = self
                        .fake
                        .as_ref()
                        .ok_or_else(|| invalid("FakeIP cache unavailable"))?;
                    let address = store.on_worker(move |store| store.allocate(&name)).await?;
                    reply.add_answer(Record::from_rdata(
                        q.name().clone(),
                        600,
                        RData::A(A(address)),
                    ));
                } else if ty != RecordType::AAAA {
                    return Err(invalid("FakeIP supports address queries only"));
                }
            }
            reply
        };
        if ty == RecordType::HTTPS {
            use hickory_proto::rr::rdata::{SVCB, svcb::SvcParamKey};
            let excluded = match self.config.strategy {
                opt::Strategy::Ipv4Only => Some(SvcParamKey::Ipv6Hint),
                opt::Strategy::Ipv6Only => Some(SvcParamKey::Ipv4Hint),
                _ => None,
            };
            if let Some(excluded) = excluded {
                for rr in reply.answers_mut() {
                    if let RData::HTTPS(record) = rr.data_mut() {
                        let params = record
                            .0
                            .svc_params()
                            .iter()
                            .filter(|(k, _)| *k != excluded)
                            .cloned()
                            .collect();
                        record.0 = SVCB::new(
                            record.0.svc_priority(),
                            record.0.target_name().clone(),
                            params,
                        );
                    }
                }
            }
        }
        encode_reply(reply, udp.then(|| usize::from(request.max_payload())))
    }

    async fn family(
        &self,
        name: &Name,
        ty: RecordType,
        server: usize,
        epoch: u64,
        dial: &impl DnsDial,
    ) -> io::Result<Vec<IpAddr>> {
        let mut name = name.clone();
        let mut seen = HashSet::new();
        loop {
            let q = Query::query(name.clone(), ty);
            let mut request = Message::new();
            request.set_recursion_desired(true).add_query(q);
            let answer = self.cached_query(&request, server, epoch, dial).await?;
            let response = answer.message();
            if response.truncated() {
                return Err(invalid("truncated DNS response"));
            }
            match response.response_code() {
                ResponseCode::NoError => {}
                ResponseCode::NXDomain => {
                    return Err(io::Error::new(
                        io::ErrorKind::NotFound,
                        "DNS name does not exist",
                    ));
                }
                _ => return Err(io::Error::other("DNS server returned failure")),
            };
            let mut followed_alias = false;
            loop {
                let records = || {
                    response
                        .answers()
                        .iter()
                        .filter(|r| r.name() == &name && r.dns_class() == DNSClass::IN)
                };
                let mut addresses = Vec::new();
                for r in records().filter(|r| r.record_type() == ty) {
                    let ip = match r.data() {
                        RData::A(v) => IpAddr::V4(v.0),
                        RData::AAAA(v) => IpAddr::V6(v.0),
                        _ => continue,
                    };
                    if !addresses.contains(&ip) {
                        addresses.push(ip);
                    }
                    if addresses.len() >= 256 {
                        break;
                    }
                }
                if !addresses.is_empty() {
                    return Ok(addresses);
                }
                let Some(alias) = records().find_map(|r| {
                    if let RData::CNAME(c) = r.data() {
                        Some(&c.0)
                    } else {
                        None
                    }
                }) else {
                    if !followed_alias {
                        return Ok(Vec::new());
                    }
                    break;
                };
                if !seen.insert(name) || seen.len() > 8 {
                    return Err(invalid("DNS alias cycle or depth limit"));
                }
                name = alias.clone();
                followed_alias = true;
            }
        }
    }
}

fn encode_reply(mut reply: Message, udp_limit: Option<usize>) -> io::Result<Vec<u8>> {
    use hickory_proto::rr::rdata::opt::EdnsCode;

    let encode = |m: &Message| {
        m.to_vec()
            .map_err(|_| invalid("cannot encode DNS response"))
    };
    let wire = encode(&reply)?;
    let Some(limit) = udp_limit.filter(|&limit| wire.len() > limit) else {
        return Ok(wire);
    };
    // Omit optional padding before discarding answers. Work only on this
    // caller's response, leaving the full answer available to TCP clients.
    if reply.signature().is_empty()
        && let Some(edns) = reply.extensions_mut()
        && edns.options().get(EdnsCode::Padding).is_some()
    {
        edns.options_mut().remove(EdnsCode::Padding);
        let compact = encode(&reply)?;
        if compact.len() <= limit {
            return Ok(compact);
        }
    }
    let mut truncated = reply.truncate();
    let wire = encode(&truncated)?;
    if wire.len() <= limit {
        return Ok(wire);
    }
    // Message::truncate keeps the OPT record, including potentially large
    // options. Keep its header (flags and extended RCODE) and the question.
    if let Some(edns) = truncated.extensions_mut() {
        *edns.options_mut() = Default::default();
    }
    let minimal = encode(&truncated)?;
    if minimal.len() > limit {
        return Err(invalid("DNS question exceeds UDP payload size"));
    }
    Ok(minimal)
}

fn check_envelope(resp: &Message, id: u16, q: &Query) -> io::Result<()> {
    if resp.message_type() != MessageType::Response
        || resp.op_code() != OpCode::Query
        || resp.id() != id
        || resp.queries() != std::slice::from_ref(q)
    {
        return Err(invalid("mismatched DNS response"));
    }
    Ok(())
}

#[cfg(test)]
mod tests;
