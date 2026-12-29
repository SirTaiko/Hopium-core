//! Compilation and validation of native engine settings.
mod listeners;
mod outbounds;
use crate::options::{ConfigBuilder, Pem};
pub(crate) use crate::options::{Credentials as User, Resolver as ResolverRef};
use ipnet::IpNet;
pub(crate) use listeners::{Inbound, InboundKind};
pub(crate) use outbounds::{Outbound, OutboundKind};
use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::Arc;

/// A field location and a static diagnostic. Credential values are never included.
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

pub(crate) fn check_count(
    path: impl Into<String>,
    count: usize,
    max: usize,
) -> Result<(), ConfigError> {
    if count > max {
        return Err(error(path, "too many entries"));
    }
    Ok(())
}

pub(crate) fn load_pem(
    input: Pem,
    base: &Path,
    path: &str,
    field: &str,
) -> Result<String, ConfigError> {
    match input {
        Pem::Inline(data) if !data.is_empty() => Ok(data),
        Pem::Inline(_) => Err(error(format!("{path}/tls/{field}"), "empty PEM data")),
        Pem::File(file) => read_pem(&base.join(file)).map_err(|_| {
            error(
                format!("{path}/tls/{field}_path"),
                "cannot read PEM file within size limit",
            )
        }),
    }
}

/// TCP dial and keepalive timeouts. The defaults are 5 s, 300 s and 75 s.
#[derive(Clone, Copy, Debug)]
pub struct TcpOptions {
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

#[derive(Clone, Default)]
pub(crate) struct Route {
    pub rule_set: Vec<crate::ruleset::Spec>,
    cache_path: Option<PathBuf>,
    pub default_domain_resolver: Option<ResolverRef>,
    pub auto_detect_interface: bool,
    pub rules: Vec<crate::route::Rule>,
    pub default: String,
}

/// Resource profile, independent of the enabled Cargo features.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub enum Optimisation {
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
        parallel: bool,
    ) -> (usize, bool) {
        let server = self == Self::Server;
        // With two workers, six queues and a separate dispatcher reduce
        // receive drops and keep both directions moving under load.
        // Keep the old socket layout for opt-in parallel reads (at most four).
        let count = sockets.unwrap_or(match (self, workers, parallel) {
            (Self::Client, _, _) => 1,
            (Self::Server, 2, false) => 6,
            _ => workers.clamp(1, 4),
        });
        let dedicated = separate
            .unwrap_or(server && ((workers == 2 && count == 6) || (workers >= 4 && count >= 4)));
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

/// Validated, immutable settings for [`crate::Engine`]. Use [`Self::builder`]
/// to construct a revision. A clone can start another independent engine.
#[derive(Clone)]
pub struct Config {
    #[cfg(target_os = "linux")]
    pub(crate) vision_runtime: Option<tokio::runtime::Handle>,
    pub(crate) optimisation: Optimisation,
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
    #[cfg(target_os = "linux")]
    pub(crate) pooled_loopback: bool,
}

impl Config {
    /// Start with the client runtime profile, no listeners and an implicit direct outbound.
    pub fn builder() -> ConfigBuilder {
        ConfigBuilder::default()
    }

    /// Select a caller-owned runtime for bulk Vision TCP work on Linux.
    ///
    /// The caller still drives admission and setup. A relay which has
    /// already transferred 256 KiB moves on its next suspension. Both
    /// runtimes must support I/O and timers and stay live until all
    /// connections using this revision finish or the engine shuts down.
    /// Stopping the second runtime cancels its relays without reconnecting.
    /// No worker pool is created by the engine. Passing `None` (the
    /// default) or the current runtime leaves the relay in place.
    #[cfg(target_os = "linux")]
    pub fn with_vision_relay_runtime(mut self, runtime: Option<tokio::runtime::Handle>) -> Self {
        self.vision_runtime = runtime;
        self
    }

    /// Allow up to four authenticated TCP sessions on this Hysteria2 route
    /// only when all current sessions are out of bidirectional stream credit.
    /// UDP always uses the primary. Configured or negotiated fixed bandwidth
    /// still forbids expansion. A value of `false` enforces a single session.
    ///
    /// Defaults to enabled for the server profile and disabled for the client
    /// profile unless the `hysteria2-client-pool` feature was selected.
    pub fn with_hysteria2_tcp_pool(
        mut self,
        tag: &str,
        enabled: bool,
    ) -> Result<Self, ConfigError> {
        let out = self
            .outbounds
            .iter_mut()
            .find(|out| out.kind == OutboundKind::Hysteria2 && out.tag == tag)
            .ok_or_else(|| error("$/outbounds", "unknown Hysteria2 outbound"))?;
        out.hy_tcp_pool = Some(enabled);
        Ok(self)
    }

    /// Opt this revision into larger local TCP reads on one busy HY2 route.
    ///
    /// The client profile must independently permit parallel sessions on
    /// one unpaced route. All listeners must be loopback proxy listeners.
    /// The group activates only with concurrent bulk data in both directions
    /// and competing multiplexed sessions. For busy local producers this
    /// can cap the TCP receive buffer until the connection closes.
    ///
    /// The default follows the `hysteria2-pooled-loopback` Cargo feature.
    /// Passing `false` overrides that default without changing session limits.
    #[cfg(target_os = "linux")]
    pub fn with_hysteria2_pooled_loopback(mut self, enabled: bool) -> Self {
        self.pooled_loopback = enabled;
        self
    }

    /// Opt a validated Hysteria2 listener into parallel UDP reads on Linux.
    /// The tag is the effective inbound tag (its decimal index if omitted).
    /// With no explicit socket count, opting in caps the Linux server default at four sockets.
    /// Changing this setting requires a restart. See [`crate::options::Hysteria2ListenerOptions`].
    pub fn with_hysteria2_parallel_intake(
        self,
        tag: &str,
        enabled: bool,
    ) -> Result<Self, ConfigError> {
        #[cfg(not(all(feature = "hysteria2-inbound", target_os = "linux")))]
        {
            let _ = (tag, enabled);
            Err(error(
                "$/inbounds",
                "parallel UDP intake requires a Linux Hysteria2 listener",
            ))
        }
        #[cfg(all(feature = "hysteria2-inbound", target_os = "linux"))]
        {
            let mut cfg = self;
            let inbound = cfg
                .inbounds
                .iter_mut()
                .find(|i| i.tag == tag && i.kind == InboundKind::Hysteria2)
                .ok_or_else(|| error("$/inbounds", "unknown Hysteria2 listener"))?;
            inbound.parallel_intake = Some(enabled);
            Ok(cfg)
        }
    }

    pub(crate) fn prepare(input: ConfigBuilder, base: &Path) -> Result<Self, ConfigError> {
        check_count("$/inbounds", input.inbounds.len(), 128)?;
        check_count("$/outbounds", input.outbounds.len(), 1024)?;
        check_count("$/route/rules", input.routing.rules.len(), 8192)?;
        check_count("$/route/rule_set", input.routing.rule_sets.len(), 64)?;
        if input
            .cache
            .as_ref()
            .is_some_and(|cache| cache.path.as_os_str().is_empty())
        {
            return Err(error("$/cache/path", "empty cache path"));
        }
        let store_fakeip = input.cache.as_ref().is_some_and(|cache| cache.store_fakeip);
        if store_fakeip && !cfg!(feature = "fakeip") {
            return Err(error(
                "$/cache/store_fakeip",
                "FakeIP requires fakeip feature",
            ));
        }
        let cache_path = input.cache.map(|cache| base.join(cache.path));
        let dns = input
            .dns
            .map(|options| {
                let mut cfg = crate::dns::DnsConfig::prepare(options, base)?;
                if store_fakeip {
                    cfg.configure_cache(cache_path.clone());
                }
                Ok(Arc::new(cfg))
            })
            .transpose()?;
        let mut cfg = Self {
            optimisation: input.optimisation,
            dns,
            inbounds: input
                .inbounds
                .into_iter()
                .enumerate()
                .map(|(i, (tag, listener))| {
                    Inbound::prepare(tag, listener, base, &format!("$/inbounds/{i}"))
                })
                .collect::<Result<_, _>>()?,
            outbounds: input
                .outbounds
                .into_iter()
                .enumerate()
                .map(|(i, (tag, out))| {
                    Outbound::prepare(tag, out, base, &format!("$/outbounds/{i}"))
                })
                .collect::<Result<_, _>>()?,
            route: Route {
                rule_set: input
                    .routing
                    .rule_sets
                    .into_iter()
                    .map(crate::ruleset::Spec::from)
                    .collect(),
                rules: Vec::with_capacity(input.routing.rules.len()),
                cache_path,
                default_domain_resolver: input.routing.default_domain_resolver,
                auto_detect_interface: input.routing.auto_detect_interface,
                default: input.routing.default,
            },
            indices: HashMap::new(),
            #[cfg(target_os = "linux")]
            vision_runtime: None,
            hy_clients: HashMap::new(),
            #[cfg(feature = "hysteria2-inbound")]
            hy_servers: HashMap::new(),
            #[cfg(target_os = "linux")]
            pooled_loopback: cfg!(feature = "hysteria2-pooled-loopback"),
        };
        cfg.validate(base, input.reserved_tcp, input.routing.rules)?;
        Ok(cfg)
    }

    fn validate(
        &mut self,
        base: &Path,
        reserved_tcp: Vec<SocketAddr>,
        rules: Vec<crate::options::Rule>,
    ) -> Result<(), ConfigError> {
        let mut inbound_tags = HashSet::new();
        let mut tun_names = HashSet::new();
        let mut managed = false;
        let mut sockets: Vec<_> = reserved_tcp.into_iter().map(|addr| (false, addr)).collect();
        for (i, listener) in self.inbounds.iter_mut().enumerate() {
            let p = format!("$/inbounds/{i}");
            if listener.tag.is_empty() {
                listener.tag = i.to_string();
            }
            if !inbound_tags.insert(listener.tag.clone()) {
                return Err(error(format!("{p}/tag"), "duplicate inbound tag"));
            }
            if listener.kind == InboundKind::Tun {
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
                if listener.auto_route || listener.dns_mode != crate::options::TunDns::Disabled {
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
                listener.hijack_by_port = listener.dns_mode == crate::options::TunDns::Hijack
                    && listener.dns_address.is_empty();
                if listener.dns_mode == crate::options::TunDns::Disabled
                    && !listener.dns_address.is_empty()
                {
                    return Err(error(
                        format!("{p}/dns_address"),
                        "DNS addresses require native or hijack mode",
                    ));
                }
                if listener.dns_mode == crate::options::TunDns::Hijack && self.dns.is_none() {
                    return Err(error(
                        format!("{p}/dns_mode"),
                        "DNS hijacking requires a configured resolver",
                    ));
                }
                if listener.dns_mode != crate::options::TunDns::Disabled
                    && listener.dns_address.is_empty()
                {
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
            let udp = listener.kind == InboundKind::Hysteria2;
            if listener.addr().port() != 0
                && sockets.iter().any(|(is_udp, addr): &(bool, SocketAddr)| {
                    let addr_ip = addr.ip();
                    let ip = listener.addr().ip();
                    let wildcard = (addr_ip.is_unspecified() || ip.is_unspecified())
                        && (ip.is_ipv6() == addr_ip.is_ipv6()
                            || (ip.is_ipv6() && ip.is_unspecified())
                            || (addr_ip.is_ipv6() && addr_ip.is_unspecified()));
                    *is_udp == udp
                        && addr.port() == listener.addr().port()
                        && (addr_ip == ip || wildcard)
                })
            {
                return Err(error(format!("{p}/listen_port"), "conflicting listener"));
            }
            sockets.push((udp, listener.addr()));
            #[cfg(feature = "hysteria2-inbound")]
            if udp {
                let server = listener.hy_server(&p)?;
                self.hy_servers
                    .insert(listener.tag.clone(), Arc::new(server));
            }
        }
        if self.outbounds.is_empty() {
            self.outbounds.push(Outbound::prepare(
                "direct".into(),
                crate::Outbound::direct(),
                base,
                "$/outbounds/0",
            )?);
        }
        for (i, out) in self.outbounds.iter_mut().enumerate() {
            let p = format!("$/outbounds/{i}");
            if out.tag.is_empty() {
                out.tag = i.to_string();
            }
            if self.indices.insert(out.tag.clone(), i).is_some() {
                return Err(error(format!("{p}/tag"), "duplicate outbound tag"));
            }

            if out.kind == OutboundKind::Hysteria2 {
                let client = out.hy_client(&p)?;
                self.hy_clients.insert(out.tag.clone(), Arc::new(client));
            }
        }
        if let Some(dns) = &mut self.dns {
            let dns = Arc::make_mut(dns);
            dns.validate(&self.indices)?;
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
                if out.kind == OutboundKind::UrlTest {
                    let member = &self.outbounds[member_index];
                    if matches!(
                        member.kind,
                        OutboundKind::UrlTest | OutboundKind::Selector | OutboundKind::Block
                    ) || !member.supports("tcp")
                    {
                        return Err(error(
                            format!("$/outbounds/{i}/outbounds/{j}"),
                            "probe requires a concrete TCP-capable outbound",
                        ));
                    }
                }
            }
            if out.kind == OutboundKind::UrlTest {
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
        for (i, rule) in rules.into_iter().enumerate() {
            use crate::options::Action;
            let p = format!("$/route/rules/{i}");
            match &rule.action {
                Action::Resolve {
                    server: Some(server),
                    ..
                } if !self.dns.as_ref().is_some_and(|d| d.has_server(server)) => {
                    return Err(error(format!("{p}/server"), "unknown DNS server"));
                }
                Action::HijackDns | Action::Resolve { .. } if self.dns.is_none() => {
                    return Err(error(format!("{p}/action"), "DNS configuration required"));
                }
                Action::Route(outbound) if !self.indices.contains_key(outbound) => {
                    return Err(error(
                        format!("{p}/outbound"),
                        "unknown or missing outbound",
                    ));
                }
                _ => {}
            }
            self.route.rules.push(crate::route::Rule::prepare(
                rule,
                &p,
                &inbound_tags,
                &set_tags,
            )?);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    #[cfg(all(feature = "hysteria2-inbound", target_os = "linux"))]
    #[test]
    fn linux_udp_defaults_follow_the_runtime_and_explicit_socket_count() {
        use super::Optimisation::{Client, Server};
        for (profile, workers, sockets, requested, expected) in [
            (Client, 8, None, None, (1, false)),
            (Client, 8, Some(4), None, (4, false)),
            (Server, 1, None, None, (1, false)),
            (Client, 2, None, None, (1, false)),
            (Client, 6, Some(6), None, (6, false)),
            (Server, 2, None, None, (6, true)),
            (Server, 2, Some(1), None, (1, false)),
            (Server, 2, Some(2), None, (2, false)),
            (Server, 2, Some(4), None, (4, false)),
            (Server, 2, Some(8), None, (8, false)),
            (Server, 2, Some(6), None, (6, true)),
            (Server, 2, None, Some(false), (6, false)),
            (Server, 2, Some(2), Some(true), (2, true)),
            (Server, 3, None, None, (3, false)),
            (Server, 5, None, None, (4, true)),
            (Server, 6, None, None, (4, true)),
            (Server, 6, Some(6), None, (6, true)),
            (Server, 6, Some(2), None, (2, false)),
            (Server, 6, Some(4), None, (4, true)),
            (Server, 6, None, Some(false), (4, false)),
            (Server, 8, None, None, (4, true)),
            (Server, 64, None, None, (4, true)),
            (Server, 3, Some(4), None, (4, false)),
            (Server, 4, Some(2), None, (2, false)),
            (Server, 4, None, None, (4, true)),
            (Server, 8, None, Some(false), (4, false)),
            (Server, 3, Some(4), Some(true), (4, true)),
            (Client, 1, None, Some(true), (1, true)),
        ] {
            assert_eq!(
                profile.hysteria_socket_plan(workers, sockets, requested, false),
                expected
            );
        }
        for (workers, sockets, expected) in [
            (2, None, (2, false)),
            (6, None, (4, true)),
            (6, Some(6), (6, true)),
            (8, Some(1), (1, false)),
        ] {
            assert_eq!(
                Server.hysteria_socket_plan(workers, sockets, None, true),
                expected
            );
        }
    }
    #[cfg(feature = "tun")]
    #[test]
    fn tun_dns_uses_a_free_on_link_address() {
        let parse = |addresses: &[&str]| {
            let tun = crate::options::Tun {
                address: addresses.iter().map(|addr| addr.parse().unwrap()).collect(),
                dns_mode: crate::options::TunDns::Native,
                ..Default::default()
            };
            super::Config::builder()
                .inbound("device", crate::Inbound::Tun(tun))
                .build()
                .map(|cfg| {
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
            let tun = crate::options::Tun {
                address: vec!["192.0.2.2/30".parse().unwrap()],
                dns_mode: crate::options::TunDns::Native,
                dns_address: vec![dns.parse().unwrap()],
                ..Default::default()
            };
            assert_eq!(
                super::Config::builder()
                    .inbound("device", crate::Inbound::Tun(tun))
                    .build()
                    .is_ok(),
                ok,
                "{dns}"
            );
        }
    }
}
