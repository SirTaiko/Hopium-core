//! DNS transports have explicit egress. Selection and cache entries belong to
//! one configuration snapshot and never fall back to the OS resolver.
mod cache;
mod fakeip;
pub(crate) use cache::RequestKey;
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

use hickory_proto::{
    op::{Message, MessageType, OpCode, Query, ResponseCode},
    rr::{DNSClass, Name, RData, RecordType},
};
use serde::Deserialize;
use tokio_rustls::rustls::pki_types::ServerName;

use crate::{config::ConfigError, engine::Stream, wire::invalid};

pub(crate) trait DnsDial: Sync {
    fn epoch(&self) -> u64 {
        0
    }
    fn refresh(&self, _key: RequestKey) -> bool {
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
    ) -> impl Future<Output = io::Result<Stream>> + Send + 'a;
    fn udp<'a>(
        &'a self,
        destination: SocketAddr,
        detour: Option<&'a str>,
        request: &'a [u8],
    ) -> impl Future<Output = io::Result<Vec<u8>>> + Send + 'a;
}

#[derive(Clone, PartialEq, Default, Deserialize)]
#[serde(default)]
struct Optimistic {
    enabled: bool,
    timeout: String,
}

#[derive(Clone, PartialEq, Deserialize, Default)]
#[serde(default)]
pub(crate) struct DnsConfig {
    optimistic: Optimistic,
    #[serde(skip)]
    stale_window: Duration,
    servers: Vec<Server>,
    direct_mode_server: String,
    rules: Vec<DnsRule>,
    #[serde(rename = "final")]
    default: String,
    strategy: String,
    disable_cache: bool,
    #[serde(skip)]
    cache_path: Option<PathBuf>,
}

#[derive(Clone, PartialEq, Deserialize)]
struct Server {
    #[serde(rename = "type")]
    kind: String,
    #[serde(default)]
    tag: String,
    #[serde(default)]
    server: String,
    #[serde(default)]
    domain_resolver: Option<crate::config::ResolverRef>,
    #[serde(default)]
    inet4_range: Option<Ipv4Net>,
    #[serde(default)]
    migration: fakeip::Migration,
    #[serde(default)]
    server_port: u16,
    #[serde(default)]
    detour: String,
    #[serde(default)]
    tls: DnsTls,
    #[serde(default = "default_path")]
    path: String,
}
fn default_path() -> String {
    "/dns-query".to_owned()
}

#[derive(Clone, Deserialize, Default)]
#[serde(default)]
struct DnsTls {
    server_name: String,
    #[serde(deserialize_with = "strings")]
    certificate: Vec<String>,
    certificate_path: Option<PathBuf>,
    #[serde(skip)]
    prepared: Option<(ServerName<'static>, tokio_rustls::TlsConnector)>,
}

impl PartialEq for DnsTls {
    fn eq(&self, other: &Self) -> bool {
        // The connector is derived from these values and the server kind.
        self.server_name == other.server_name
            && self.certificate == other.certificate
            && self.certificate_path == other.certificate_path
    }
}
#[derive(Clone, PartialEq, Deserialize, Default)]
#[serde(default)]
struct DnsRule {
    #[serde(rename = "type")]
    kind: String,
    mode: String,
    rules: Vec<DnsRule>,
    invert: bool,
    #[serde(deserialize_with = "strings")]
    domain_regex: Vec<String>,
    #[serde(skip)]
    patterns: Option<Patterns>,
    #[serde(deserialize_with = "strings")]
    domain: Vec<String>,
    #[serde(deserialize_with = "strings")]
    domain_suffix: Vec<String>,
    #[serde(deserialize_with = "strings")]
    query_type: Vec<String>,
    action: String,
    clash_mode: String,
    server: String,
}
#[derive(Clone)]
struct Patterns(regex::RegexSet);
impl PartialEq for Patterns {
    fn eq(&self, other: &Self) -> bool {
        self.0.patterns() == other.0.patterns()
    }
}
fn strings<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Vec<String>, D::Error> {
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum OneOrMany {
        One(String),
        Many(Vec<String>),
    }
    Ok(match OneOrMany::deserialize(d)? {
        OneOrMany::One(one) => vec![one],
        OneOrMany::Many(many) => many,
    })
}
fn config_error(path: String, message: &'static str) -> ConfigError {
    ConfigError { path, message }
}
impl DnsConfig {
    pub fn system() -> Self {
        Self {
            default: "local".into(),
            servers: vec![Server {
                kind: "local".into(),
                tag: "local".into(),
                server: String::new(),
                domain_resolver: None,
                inet4_range: None,
                migration: Default::default(),
                server_port: 53,
                detour: String::new(),
                tls: Default::default(),
                path: default_path(),
            }],
            ..Self::default()
        }
    }
    pub(crate) fn has_server(&self, tag: &str) -> bool {
        self.servers.iter().any(|s| s.tag == tag)
    }
    pub(crate) fn configure_cache(&mut self, path: Option<PathBuf>) {
        self.cache_path = path;
    }
    pub(crate) fn validate_paths(&self, cfg: &crate::Config) -> Result<(), ConfigError> {
        let n = cfg.outbounds.len();
        let server_index: HashMap<_, _> = self
            .servers
            .iter()
            .enumerate()
            .map(|(i, s)| (s.tag.as_str(), i + n))
            .collect();
        if !self.direct_mode_server.is_empty() && !self.has_server(&self.direct_mode_server) {
            return Err(config_error(
                "$/dns/direct_mode_server".into(),
                "unknown Direct mode DNS server",
            ));
        }
        // The two graphs are identical without a Direct-mode override.
        let modes: &[bool] = if self.direct_mode_server.is_empty() {
            &[false]
        } else {
            &[false, true]
        };
        for &direct in modes {
            let mut edges = vec![Vec::<usize>::new(); n + self.servers.len()];
            let resolve =
                |r: &crate::config::ResolverRef, p: String| -> Result<usize, ConfigError> {
                    let specified = server_index
                        .get(r.tag())
                        .copied()
                        .ok_or_else(|| config_error(p, "unknown bootstrap DNS server"))?;
                    Ok(if direct {
                        server_index[self.direct_mode_server.as_str()]
                    } else {
                        specified
                    })
                };
            for (i, o) in cfg.outbounds.iter().enumerate() {
                for member in &o.outbounds {
                    edges[i].push(cfg.indices[member]);
                }
                if !o.server.is_empty()
                    && o.server.parse::<IpAddr>().is_err()
                    && let Some(r) = o
                        .domain_resolver
                        .as_ref()
                        .or(cfg.route.default_domain_resolver.as_ref())
                {
                    edges[i].push(resolve(r, format!("$/outbounds/{i}/domain_resolver"))?);
                }
            }
            for (i, s) in self.servers.iter().enumerate() {
                if !s.detour.is_empty() {
                    edges[i + n].push(cfg.indices[&s.detour]);
                }
                if !s.server.is_empty() && s.server.parse::<IpAddr>().is_err() {
                    let r = s
                        .domain_resolver
                        .as_ref()
                        .or(cfg.route.default_domain_resolver.as_ref())
                        .ok_or_else(|| {
                            config_error(
                                format!("$/dns/servers/{i}/domain_resolver"),
                                "DNS server hostname requires a bootstrap resolver",
                            )
                        })?;
                    edges[i + n].push(resolve(r, format!("$/dns/servers/{i}/domain_resolver"))?);
                } else if let Some(r) = s.domain_resolver.as_ref() {
                    resolve(r, format!("$/dns/servers/{i}/domain_resolver"))?;
                }
            }
            // Iterative DFS also covers every selectable alternative in a detour.
            let mut marks = vec![0; edges.len()];
            for start in 0..edges.len() {
                if marks[start] != 0 {
                    continue;
                }
                let mut stack = vec![(start, 0)];
                marks[start] = 1;
                while let Some((node, idx)) = stack.last_mut() {
                    if *idx == edges[*node].len() {
                        marks[*node] = 2;
                        stack.pop();
                        continue;
                    }
                    let next = edges[*node][*idx];
                    *idx += 1;
                    match marks[next] {
                        0 => {
                            marks[next] = 1;
                            stack.push((next, 0));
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
    pub(crate) fn inherit_bootstrap(&mut self, default: Option<&crate::config::ResolverRef>) {
        for s in &mut self.servers {
            if !s.server.is_empty()
                && s.server.parse::<IpAddr>().is_err()
                && s.domain_resolver.is_none()
            {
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
        base: &Path,
    ) -> Result<(), ConfigError> {
        if self.disable_cache && self.optimistic.enabled {
            return Err(config_error(
                "$/dns/optimistic/enabled".into(),
                "optimistic conflicts with disable_cache",
            ));
        }
        let window =
            crate::urltest::duration(&self.optimistic.timeout, Duration::from_secs(3 * 86400))
                .ok_or_else(|| {
                    config_error("$/dns/optimistic/timeout".into(), "invalid cache duration")
                })?;
        self.stale_window = if self.optimistic.enabled {
            window
        } else {
            Duration::ZERO
        };
        let mut tags = HashSet::new();
        let mut fake = false;
        for (i, s) in self.servers.iter_mut().enumerate() {
            let p = format!("$/dns/servers/{i}");
            if s.tag.is_empty() {
                s.tag = i.to_string();
            }
            if !tags.insert(s.tag.clone()) {
                return Err(config_error(format!("{p}/tag"), "duplicate DNS server tag"));
            }
            if s.kind == "fakeip" {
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
                        "FakeIP requires enabled persistent cache_file with store_fakeip",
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
            if s.kind != "local" && !crate::wire::valid_host(&s.server) {
                return Err(config_error(
                    format!("{p}/server"),
                    "invalid DNS transport host",
                ));
            }
            if !s.detour.is_empty() && !outbounds.contains_key(&s.detour) {
                return Err(config_error(format!("{p}/detour"), "unknown DNS outbound"));
            }
            if s.server_port == 0 {
                s.server_port = match s.kind.as_str() {
                    "https" => 443,
                    "tls" => 853,
                    _ => 53,
                };
            }
            if matches!(s.kind.as_str(), "tls" | "https") {
                if s.tls.server_name.is_empty() {
                    s.tls.server_name = s.server.to_string();
                }
                let name = ServerName::try_from(s.tls.server_name.clone()).map_err(|_| {
                    config_error(format!("{p}/tls/server_name"), "invalid TLS server name")
                })?;
                if let Some(path) = s.tls.certificate_path.take() {
                    if !s.tls.certificate.is_empty() {
                        return Err(config_error(
                            format!("{p}/tls/certificate"),
                            "choose either inline CA or certificate path",
                        ));
                    }
                    let pem = crate::config::read_pem(&base.join(path)).map_err(|_| {
                        config_error(
                            format!("{p}/tls/certificate_path"),
                            "cannot read DNS CA file within size limit",
                        )
                    })?;
                    s.tls.certificate.push(pem);
                }
                let client = s.tls.client(s.kind == "https").map_err(|_| {
                    config_error(format!("{p}/tls/certificate"), "invalid DNS trust anchors")
                })?;
                s.tls.prepared = Some((name, client));
            }
            if s.kind == "https"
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
        if !tags.contains(&self.default) {
            return Err(config_error("$/dns/final".into(), "unknown DNS server"));
        }
        for (i, r) in self.rules.iter_mut().enumerate() {
            if r.action != "predefined" && !tags.contains(&r.server) {
                return Err(config_error(
                    format!("$/dns/rules/{i}/server"),
                    "unknown DNS server",
                ));
            }
            r.validate(&format!("$/dns/rules/{i}"), 0)?;
        }
        Ok(())
    }
}

impl DnsRule {
    fn validate(&mut self, p: &str, depth: usize) -> Result<(), ConfigError> {
        if depth >= 16 {
            return Err(config_error(
                p.to_owned(),
                "logical DNS rule is nested too deeply",
            ));
        }
        if self.kind == "logical" {
            for (i, rule) in self.rules.iter_mut().enumerate() {
                rule.validate(&format!("{p}/rules/{i}"), depth + 1)?;
            }
            return Ok(());
        }
        if !self.domain_regex.is_empty() {
            self.patterns = Some(Patterns(
                regex::RegexSetBuilder::new(&self.domain_regex)
                    .size_limit(128 * 1024)
                    .dfa_size_limit(128 * 1024)
                    .build()
                    .map_err(|_| {
                        config_error(
                            format!("{p}/domain_regex"),
                            "invalid or oversized DNS regular expression",
                        )
                    })?,
            ));
        }
        for (field, values) in [
            ("domain", &mut self.domain),
            ("domain_suffix", &mut self.domain_suffix),
        ] {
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
        if self.clash_mode.is_empty()
            && self.domain.is_empty()
            && self.domain_suffix.is_empty()
            && self.query_type.is_empty()
            && self.domain_regex.is_empty()
        {
            return Err(config_error(p.to_owned(), "empty DNS rule"));
        }
        Ok(())
    }
    fn matches(&self, name: &str, mode: &str, ty: RecordType) -> bool {
        if self.kind == "logical" {
            let matches = |r: &DnsRule| r.matches(name, mode, ty);
            let matched = if self.mode == "and" {
                self.rules.iter().all(matches)
            } else {
                self.rules.iter().any(matches)
            };
            return matched != self.invert;
        }
        let domain_match =
            self.domain.is_empty() && self.domain_suffix.is_empty() && self.patterns.is_none()
                || self.patterns.as_ref().is_some_and(|p| p.0.is_match(name))
                || self.domain.iter().any(|d| d == name)
                || self.domain_suffix.iter().any(|s| {
                    if s.starts_with('.') {
                        return name.ends_with(s);
                    }
                    name == s || name.strip_suffix(s).is_some_and(|p| p.ends_with('.'))
                });
        let matched = (self.clash_mode.is_empty() || self.clash_mode.eq_ignore_ascii_case(mode))
            && domain_match
            && (self.query_type.is_empty()
                || self.query_type.iter().any(|kind| kind == <&str>::from(ty)));
        matched != self.invert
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
        let mut tag =
            if explicit.is_some() && mode == "Direct" && !cfg.direct_mode_server.is_empty() {
                Some(cfg.direct_mode_server.as_str())
            } else {
                explicit
            };
        if tag.is_none() {
            for rule in &cfg.rules {
                if !rule.matches(name, mode, ty) {
                    continue;
                }
                if rule.action == "predefined" {
                    return Ok(None);
                }
                if !inbound_dns
                    && cfg
                        .servers
                        .iter()
                        .any(|s| s.tag == rule.server && s.kind == "fakeip")
                {
                    continue;
                }
                tag = Some(&rule.server);
                break;
            }
        }
        let selected = tag.unwrap_or(&cfg.default);
        let idx = cfg
            .servers
            .iter()
            .position(|s| s.tag == selected)
            .ok_or_else(|| invalid("unknown DNS server"))?;
        if cfg.servers[idx].kind == "fakeip" && !inbound_dns {
            return Err(invalid("FakeIP cannot resolve an outbound destination"));
        }
        Ok(Some(idx))
    }
    pub(crate) async fn lookup(
        &self,
        name: &str,
        explicit_server: Option<&str>,
        mode: &str,
        context_epoch: u64,
        dial: &impl DnsDial,
    ) -> io::Result<Vec<IpAddr>> {
        self.lookup_with_strategy(name, explicit_server, mode, context_epoch, None, dial)
            .await
    }
    pub(crate) async fn lookup_with_strategy(
        &self,
        name: &str,
        explicit_server: Option<&str>,
        mode: &str,
        context_epoch: u64,
        strategy: Option<&str>,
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
        let strategy = strategy.filter(|s| !s.is_empty()).unwrap_or(&cfg.strategy);
        let values = match strategy {
            "ipv4_only" => lookup(RecordType::A).await?,
            "ipv6_only" => lookup(RecordType::AAAA).await?,
            _ => {
                let (v4, v6) = tokio::join!(lookup(RecordType::A), lookup(RecordType::AAAA));
                let (preferred, other) = if strategy == "prefer_ipv6" {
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
        let filtered = (self.config.strategy == "ipv4_only" && ty == RecordType::AAAA)
            || (self.config.strategy == "ipv6_only" && ty == RecordType::A);
        let selected = if filtered {
            None
        } else {
            self.select(&name, ty, None, mode, true)?
        };
        let mut reply = if let Some(server) = selected
            && self.config.servers[server].kind != "fakeip"
        {
            self.cached_query(&request, server, dial.epoch(), dial)
                .await?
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
            let excluded = match self.config.strategy.as_str() {
                "ipv4_only" => Some(SvcParamKey::Ipv6Hint),
                "ipv6_only" => Some(SvcParamKey::Ipv4Hint),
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
            let response = self.cached_query(&request, server, epoch, dial).await?;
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
