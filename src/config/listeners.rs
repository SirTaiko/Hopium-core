use super::*;
use crate::options::{self as opt, ProxyProtocol, TunDns};

#[cfg(feature = "hysteria2-inbound")]
#[derive(Clone, PartialEq)]
struct HysteriaBinding {
    certificate: String,
    key: String,
    passwords: Vec<String>,
    options: opt::Hysteria2ListenerOptions,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum InboundKind {
    Proxy(ProxyProtocol),
    Tun,
    #[cfg(feature = "vless-inbound")]
    Vless,
    Hysteria2,
}

/// The validated binding also carries derived TUN settings and compiled
/// authentication material. None of these can be supplied by an embedder.
#[derive(Clone, PartialEq)]
pub(crate) struct Inbound {
    pub kind: InboundKind,
    pub tag: String,
    bind: SocketAddr,
    pub interface_name: String,
    pub auto_route: bool,
    pub auto_redirect: bool,
    pub strict_route: bool,
    pub dns_mode: TunDns,
    pub hijack_by_port: bool,
    pub dns_address: Vec<IpAddr>,
    pub route_address: Vec<IpNet>,
    pub route_exclude_address: Vec<IpNet>,
    pub iproute2_rule_index: u32,
    pub iproute2_table_index: u32,
    pub address: Vec<IpNet>,
    pub mtu: u16,
    pub users: Vec<User>,
    #[cfg(feature = "vless-inbound")]
    pub vless_users: Arc<[[u8; 16]]>,
    #[cfg(feature = "vless-inbound")]
    pub vless_reality: Option<Arc<hopium_reality_server::Server>>,
    #[cfg(feature = "hysteria2-inbound")]
    pub quic_peer_limit: Option<u16>,
    #[cfg(all(feature = "hysteria2-inbound", target_os = "linux"))]
    pub(super) parallel_intake: Option<bool>,
    #[cfg(feature = "hysteria2-inbound")]
    hysteria: Option<Arc<HysteriaBinding>>,
}

impl Inbound {
    pub(super) fn prepare(
        tag: String,
        input: opt::Inbound,
        base: &Path,
        p: &str,
    ) -> Result<Self, ConfigError> {
        #[cfg(not(feature = "hysteria2-inbound"))]
        let _ = base;
        let mut users = vec![];
        let mut tun = opt::Tun::default();
        #[cfg(feature = "vless-inbound")]
        let mut vless_users = Arc::default();
        #[cfg(feature = "vless-inbound")]
        let mut vless_reality = None;
        #[cfg(feature = "hysteria2-inbound")]
        let mut quic_peer_limit = None;
        #[cfg(feature = "hysteria2-inbound")]
        let mut hysteria = None;
        let (kind, bind) = match input {
            opt::Inbound::Proxy {
                protocol,
                listen,
                users: credentials,
            } => {
                users = credentials;
                (InboundKind::Proxy(protocol), listen)
            }
            opt::Inbound::Tun(options) => {
                if !cfg!(feature = "tun") {
                    return Err(error(
                        format!("{p}/type"),
                        "TUN inbound requires tun feature",
                    ));
                }
                if options.interface_name.len() > 15
                    || !options
                        .interface_name
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
                {
                    return Err(error(
                        format!("{p}/interface_name"),
                        "invalid TUN interface name",
                    ));
                }
                if (1..1280).contains(&options.mtu) {
                    return Err(error(format!("{p}/mtu"), "TUN MTU must be at least 1280"));
                }
                if options.iproute2_table_index > i32::MAX as u32 {
                    return Err(error(
                        format!("{p}/iproute2_table_index"),
                        "routing table index out of range",
                    ));
                }
                if options.iproute2_rule_index > 32760 {
                    return Err(error(
                        format!("{p}/iproute2_rule_index"),
                        "routing index out of range",
                    ));
                }
                for (field, count) in [
                    ("address", options.address.len()),
                    ("dns_address", options.dns_address.len()),
                    ("route_address", options.route_address.len()),
                    ("route_exclude_address", options.route_exclude_address.len()),
                ] {
                    check_count(format!("{p}/{field}"), count, 1024)?;
                }
                tun = options;
                (InboundKind::Tun, SocketAddr::from(([127, 0, 0, 1], 0)))
            }
            #[cfg(not(feature = "vless-inbound"))]
            opt::Inbound::Vless(_) => {
                return Err(error(
                    format!("{p}/type"),
                    "VLESS inbound requires vless-inbound feature",
                ));
            }
            #[cfg(feature = "vless-inbound")]
            opt::Inbound::Vless(options) => {
                if options.users.is_empty() {
                    return Err(error(
                        format!("{p}/users"),
                        "at least one VLESS user required",
                    ));
                }
                vless_users = options.users.into();
                if let Some(keys) = options.reality {
                    let invalid = || {
                        error(
                            format!("{p}/tls/reality"),
                            "invalid REALITY server configuration",
                        )
                    };
                    if !crate::wire::valid_host(&keys.handshake.host) {
                        return Err(invalid());
                    }
                    vless_reality = Some(Arc::new(
                        hopium_reality_server::Server::new(
                            &keys.server_name,
                            &keys.handshake.host,
                            keys.handshake.port,
                            &keys.private_key,
                            &keys.short_ids,
                        )
                        .map_err(|_| invalid())?,
                    ));
                }
                (InboundKind::Vless, options.listen)
            }
            #[cfg(not(feature = "hysteria2-inbound"))]
            opt::Inbound::Hysteria2(_) => {
                return Err(error(
                    format!("{p}/type"),
                    "Hysteria2 inbound requires hysteria2-inbound feature",
                ));
            }
            #[cfg(feature = "hysteria2-inbound")]
            opt::Inbound::Hysteria2(mut server) => {
                let opts = &mut server.options;
                quic_peer_limit = opts.quic_peer_limit.take();
                if quic_peer_limit == Some(0) {
                    return Err(error(
                        format!("{p}/quic_peer_limit"),
                        "expected a positive peer limit",
                    ));
                }
                #[cfg(not(target_os = "linux"))]
                if opts.udp_sockets.is_some()
                    || opts.udp_receive_thread.is_some()
                    || opts.transport.udp_receive_buffer_size.is_some()
                    || opts.udp_send_buffer_size.is_some()
                {
                    return Err(error(p, "Hysteria2 UDP socket options require Linux"));
                }
                hysteria = Some(Arc::new(HysteriaBinding {
                    certificate: load_pem(server.certificate, base, p, "certificate")?,
                    key: load_pem(server.key, base, p, "key")?,
                    passwords: server.passwords,
                    options: server.options,
                }));
                (InboundKind::Hysteria2, server.listen)
            }
        };
        Ok(Self {
            kind,
            tag,
            bind,
            users,
            interface_name: tun.interface_name,
            auto_route: tun.auto_route,
            auto_redirect: tun.auto_redirect,
            strict_route: tun.strict_route,
            dns_mode: match tun.dns_mode {
                TunDns::Auto if tun.auto_route => TunDns::Hijack,
                TunDns::Auto => TunDns::Disabled,
                explicit => explicit,
            },
            hijack_by_port: false,
            dns_address: tun.dns_address,
            route_address: tun.route_address,
            route_exclude_address: tun.route_exclude_address,
            iproute2_rule_index: tun.iproute2_rule_index,
            iproute2_table_index: tun.iproute2_table_index,
            address: tun.address,
            mtu: if tun.mtu == 0 { u16::MAX } else { tun.mtu },
            #[cfg(feature = "vless-inbound")]
            vless_users,
            #[cfg(feature = "vless-inbound")]
            vless_reality,
            #[cfg(feature = "hysteria2-inbound")]
            quic_peer_limit,
            #[cfg(all(feature = "hysteria2-inbound", target_os = "linux"))]
            parallel_intake: None,
            #[cfg(feature = "hysteria2-inbound")]
            hysteria,
        })
    }

    pub(crate) fn same_binding(&self, next: &Self) -> bool {
        if self == next {
            return true;
        }
        #[cfg(feature = "hysteria2-inbound")]
        if self.kind == InboundKind::Hysteria2 {
            // Admission is hot. An explicit opt-out is equivalent to today's default.
            let mut updated = self.clone();
            updated.quic_peer_limit = next.quic_peer_limit;
            #[cfg(target_os = "linux")]
            if self.parallel_requested() == next.parallel_requested() {
                updated.parallel_intake = next.parallel_intake;
            }
            return updated == *next;
        }
        false
    }

    pub fn addr(&self) -> SocketAddr {
        self.bind
    }

    #[cfg(all(feature = "hysteria2-inbound", target_os = "linux"))]
    pub(crate) fn socket_plan(
        &self,
        profile: Optimisation,
        workers: usize,
    ) -> Option<(usize, bool)> {
        let options = &self.hysteria.as_ref()?.options;
        Some(profile.hysteria_socket_plan(
            workers,
            options.udp_sockets,
            options.udp_receive_thread,
            self.parallel_requested(),
        ))
    }

    #[cfg(all(feature = "hysteria2-inbound", target_os = "linux"))]
    pub(crate) fn parallel_requested(&self) -> bool {
        // Independent readers remain opt-in for every measured worker count.
        self.parallel_intake.unwrap_or(false)
    }

    #[cfg(all(feature = "hysteria2-inbound", target_os = "linux"))]
    pub(crate) fn requires_receiver(&self) -> bool {
        self.hysteria
            .as_ref()
            .is_some_and(|s| s.options.udp_receive_thread == Some(true))
    }

    #[cfg(feature = "hysteria2-inbound")]
    pub(crate) fn hy_server(
        &self,
        path: &str,
    ) -> Result<hopium_hysteria2::ServerConfig, ConfigError> {
        let binding = self
            .hysteria
            .as_ref()
            .ok_or_else(|| error(path, "missing Hysteria2 listener"))?;
        let options = &binding.options;
        let transport = &options.transport;
        let mut server = hopium_hysteria2::ServerConfig::new(
            &binding.certificate,
            &binding.key,
            binding.passwords.clone(),
        )
        .map_err(|_| {
            error(
                format!("{path}/tls"),
                "invalid Hysteria2 certificate, key or credentials",
            )
        })?;
        if let Some(bytes) = transport.quic_stream_receive_window {
            server = server.with_quic_stream_receive_window(bytes).map_err(|_| {
                error(
                    format!("{path}/quic_stream_receive_window"),
                    "invalid stream receive window",
                )
            })?;
        }
        if let Some(bytes) = options.stream_send_budget {
            server = server.with_stream_send_budget(bytes).map_err(|_| {
                error(
                    format!("{path}/stream_send_budget"),
                    "invalid stream send budget",
                )
            })?;
        }
        #[cfg(target_os = "linux")]
        {
            server = server
                .with_udp_buffers(
                    transport.udp_receive_buffer_size,
                    options.udp_send_buffer_size,
                )
                .map_err(|_| {
                    error(
                        format!("{path}/udp_buffers"),
                        "invalid UDP receive or send buffer size",
                    )
                })?;
            if let Some(count) = options.udp_sockets {
                server = server.with_udp_sockets(count).map_err(|_| {
                    error(
                        format!("{path}/udp_sockets"),
                        "expected 1 to 16 UDP sockets",
                    )
                })?;
            }
        }
        server
            .with_bbr(transport.bbr_profile)
            .with_bandwidth(
                transport.up_mbps.into(),
                transport.down_mbps.into(),
                options.ignore_client_bandwidth,
            )
            .map_err(|_| error(path, "invalid Hysteria2 bandwidth"))
    }
}
