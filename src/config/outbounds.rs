use super::*;
use crate::options as opt;
use std::time::Duration;

#[derive(Clone, Copy, Default, PartialEq, Eq)]
pub(crate) enum OutboundKind {
    #[default]
    Direct,
    Block,
    Socks,
    Vless,
    Hysteria2,
    Selector,
    UrlTest,
}

#[derive(Clone, Default)]
pub(crate) struct Outbound {
    pub kind: OutboundKind,
    pub tag: String,
    pub server_ip: Option<IpAddr>,
    pub server: String,
    pub server_port: u16,
    pub domain_resolver: Option<ResolverRef>,
    pub tcp_options: TcpOptions,
    pub username: String,
    pub password: String,
    network: Option<opt::Network>,
    pub vless: Option<Arc<opt::VlessClient>>,
    pub fast_open: bool,
    pub hy_tcp_pool: Option<bool>,
    hysteria: Option<Arc<HysteriaClient>>,
    pub outbounds: Vec<String>,
    pub default: String,
    pub interrupt_exist_connections: bool,
    pub url_test: Option<Arc<crate::urltest::Settings>>,
    pub probe_domain_resolvers: HashMap<String, ResolverRef>,
}

struct HysteriaClient {
    server_name: String,
    certificate: Option<String>,
    transport: opt::Hysteria2Options,
    quic_receive_window: Option<u32>,
}

impl Outbound {
    pub(super) fn prepare(
        tag: String,
        input: opt::Outbound,
        base: &Path,
        p: &str,
    ) -> Result<Self, ConfigError> {
        let mut out = Self {
            tag,
            ..Self::default()
        };
        match input {
            opt::Outbound::Direct(dial) => {
                out.kind = OutboundKind::Direct;
                out.dial_options(dial, p)?;
            }
            opt::Outbound::Block => out.kind = OutboundKind::Block,
            opt::Outbound::Socks(client) => {
                out.kind = OutboundKind::Socks;
                out.network = Some(opt::Network::Tcp);
                out.endpoint(client.endpoint, p)?;
                out.dial_options(client.dial, p)?;
                if let Some(user) = client.credentials {
                    if user.username.len() > 255
                        || user.password.len() > 255
                        || user.username.is_empty()
                        || user.password.is_empty()
                    {
                        return Err(error(format!("{p}/username"), "invalid SOCKS5 credentials"));
                    }
                    out.username = user.username;
                    out.password = user.password;
                }
            }
            opt::Outbound::Vless(client) => {
                out.kind = OutboundKind::Vless;
                out.network = client.network;
                out.endpoint(client.endpoint.clone(), p)?;
                out.dial_options(client.dial.clone(), p)?;
                out.vless = Some(Arc::new(client));
            }
            opt::Outbound::Hysteria2(client) => {
                out.kind = OutboundKind::Hysteria2;
                out.endpoint(client.endpoint, p)?;
                #[cfg(not(target_os = "linux"))]
                if client.transport.udp_receive_buffer_size.is_some() {
                    return Err(error(
                        format!("{p}/udp_receive_buffer_size"),
                        "Hysteria2 UDP socket options require Linux",
                    ));
                }
                out.domain_resolver = client.resolver;
                out.fast_open = client.fast_open;
                out.password = client.password;
                out.hysteria = Some(Arc::new(HysteriaClient {
                    server_name: client.tls.server_name,
                    certificate: client
                        .tls
                        .certificate
                        .map(|pem| load_pem(pem, base, p, "certificate"))
                        .transpose()?,
                    transport: client.transport,
                    quic_receive_window: client.quic_receive_window,
                }));
            }
            opt::Outbound::Selector(selector) => {
                out.kind = OutboundKind::Selector;
                out.members(selector.members, p)?;
                out.default = selector.default;
                out.interrupt_exist_connections = selector.interrupt_existing;
            }
            opt::Outbound::UrlTest(group) => {
                out.kind = OutboundKind::UrlTest;
                out.url_test = Some(Arc::new(crate::urltest::Settings::new(&group, p)?));
                out.members(group.members, p)?;
                out.interrupt_exist_connections = group.interrupt_existing;
                out.probe_domain_resolvers = group.resolvers;
            }
        }
        Ok(out)
    }

    fn members(&mut self, members: Vec<String>, path: &str) -> Result<(), ConfigError> {
        let mut unique = HashSet::new();
        if members.is_empty()
            || members
                .iter()
                .any(|tag| tag.is_empty() || !unique.insert(tag))
        {
            return Err(error(
                format!("{path}/outbounds"),
                "expected nonempty, unique group members",
            ));
        }
        self.outbounds = members;
        Ok(())
    }

    fn endpoint(&mut self, endpoint: opt::Endpoint, path: &str) -> Result<(), ConfigError> {
        if endpoint.port == 0 {
            return Err(error(
                format!("{path}/server_port"),
                "expected nonzero server port",
            ));
        }
        self.server_ip = endpoint.host.parse().ok();
        if self.server_ip.is_none() && !crate::wire::valid_name(&endpoint.host) {
            return Err(error(format!("{path}/server"), "expected IP or hostname"));
        }
        self.server = endpoint.host;
        self.server_port = endpoint.port;
        Ok(())
    }

    fn dial_options(&mut self, dial: opt::DialOptions, path: &str) -> Result<(), ConfigError> {
        for (field, duration) in [
            ("connect_timeout", dial.tcp.connect),
            ("tcp_keep_alive", dial.tcp.idle),
            ("tcp_keep_alive_interval", dial.tcp.interval),
        ] {
            if duration.is_zero() || duration > Duration::from_secs(31_536_000) {
                return Err(error(format!("{path}/{field}"), "invalid socket duration"));
            }
            if field != "connect_timeout" && duration.as_secs() == 0 {
                return Err(error(
                    format!("{path}/{field}"),
                    "TCP keepalive requires at least one second",
                ));
            }
        }
        self.tcp_options = dial.tcp;
        self.domain_resolver = dial.resolver;
        Ok(())
    }

    pub(crate) fn supports(&self, network: &str) -> bool {
        self.network.is_none_or(|n| n.as_str() == network)
    }

    pub(crate) fn vision(&self) -> bool {
        self.vless
            .as_ref()
            .is_some_and(|client| client.reality.is_some())
    }

    pub(crate) fn allow_hy_tcp_pool(&self, profile: Optimisation) -> bool {
        self.unlimited_bandwidth()
            && self.hy_tcp_pool.unwrap_or(
                profile == Optimisation::Server || cfg!(feature = "hysteria2-client-pool"),
            )
    }

    pub(crate) fn unlimited_bandwidth(&self) -> bool {
        self.hysteria
            .as_ref()
            .is_some_and(|c| c.transport.up_mbps == 0 && c.transport.down_mbps == 0)
    }

    pub(crate) fn hy_client(
        &self,
        path: &str,
    ) -> Result<hopium_hysteria2::ClientConfig, ConfigError> {
        let options = self
            .hysteria
            .as_ref()
            .ok_or_else(|| error(path, "missing Hysteria2 client"))?;
        let transport = &options.transport;
        let mut client = hopium_hysteria2::ClientConfig::new(
            self.server.clone(),
            self.server_port,
            options.server_name.clone(),
            self.password.clone(),
            options.certificate.clone(),
        )
        .map_err(|_| {
            error(
                format!("{path}/tls"),
                "invalid Hysteria2 TLS or credentials",
            )
        })?
        .with_bbr(transport.bbr_profile)
        .with_down_mbps(transport.down_mbps.into())
        .map_err(|_| error(format!("{path}/down_mbps"), "invalid bandwidth"))?
        .with_up_mbps(transport.up_mbps.into())
        .map_err(|_| error(format!("{path}/up_mbps"), "invalid bandwidth"))?;
        if let Some(bytes) = transport.quic_stream_receive_window {
            client = client.with_quic_stream_receive_window(bytes).map_err(|_| {
                error(
                    format!("{path}/quic_stream_receive_window"),
                    "invalid stream receive window",
                )
            })?;
        }
        if let Some(bytes) = options.quic_receive_window {
            client = client.with_quic_receive_window(bytes).map_err(|_| {
                error(
                    format!("{path}/quic_receive_window"),
                    "invalid connection receive window",
                )
            })?;
        }
        #[cfg(target_os = "linux")]
        if let Some(bytes) = transport.udp_receive_buffer_size {
            client = client.with_udp_receive_buffer_size(bytes).map_err(|_| {
                error(
                    format!("{path}/udp_receive_buffer_size"),
                    "invalid UDP receive buffer size",
                )
            })?;
        }
        Ok(client)
    }
}
