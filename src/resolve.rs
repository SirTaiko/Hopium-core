use crate::{
    config::Outbound,
    dns::DnsDial,
    engine::{Snapshot, Stream},
    vless,
    wire::{Target, invalid},
};
use std::{
    borrow::Cow,
    collections::HashMap,
    io,
    net::{IpAddr, SocketAddr},
    sync::Arc,
};

#[derive(Clone)]
pub(crate) struct Context {
    pub snapshot: Arc<Snapshot>,
    pub choices: Arc<HashMap<String, String>>,
    pub mode: &'static str,
    pub epoch: u64,
}
impl Context {
    pub async fn direct_ips(&self, out: Option<&Outbound>, host: &str) -> io::Result<Vec<IpAddr>> {
        let reference = out.and_then(|o| o.domain_resolver.as_ref()).or(self
            .snapshot
            .cfg
            .route
            .default_domain_resolver
            .as_ref());
        self.lookup_with_strategy(
            host,
            reference.map(|r| r.tag()),
            reference.and_then(|r| r.strategy()),
        )
        .await
    }

    // Break the DNS -> detour -> endpoint DNS future type cycle only
    // when the endpoint actually requires a lookup.
    fn named_endpoint<'a>(
        &'a self,
        out: &'a Outbound,
    ) -> futures_util::future::BoxFuture<'a, io::Result<Vec<IpAddr>>> {
        Box::pin(self.direct_ips(Some(out), &out.server))
    }

    pub async fn endpoint_ips<'a>(&self, out: &'a Outbound) -> io::Result<Cow<'a, [IpAddr]>> {
        if out.server_ip.is_some() {
            return Ok(Cow::Borrowed(out.server_ip.as_slice()));
        }
        Ok(Cow::Owned(self.named_endpoint(out).await?))
    }
    pub async fn endpoint_tcp(&self, out: &Outbound) -> io::Result<tokio::net::TcpStream> {
        let ips = self.endpoint_ips(out).await?;
        let peers = ips
            .iter()
            .copied()
            .map(|ip| SocketAddr::new(ip, out.server_port));
        self.snapshot.egress.tcp(peers, out.tcp_options).await
    }
    pub async fn lookup(&self, name: &str, server: Option<&str>) -> io::Result<Vec<IpAddr>> {
        self.lookup_with_strategy(name, server, None).await
    }

    pub async fn lookup_with_strategy(
        &self,
        name: &str,
        server: Option<&str>,
        strategy: Option<&str>,
    ) -> io::Result<Vec<IpAddr>> {
        if let Some(resolver) = &self.snapshot.resolver {
            return match strategy {
                None => {
                    resolver
                        .lookup(name, server, self.mode, self.epoch, self)
                        .await
                }
                Some(strategy) => {
                    resolver
                        .lookup_with_strategy(
                            name,
                            server,
                            self.mode,
                            self.epoch,
                            Some(strategy),
                            self,
                        )
                        .await
                }
            };
        }
        if let Ok(ip) = name.parse() {
            return Ok(vec![ip]);
        }
        if server.is_some() {
            return Err(invalid("unknown DNS server"));
        }
        Ok(tokio::net::lookup_host((name, 0))
            .await?
            .map(|s| s.ip())
            .collect())
    }

    pub async fn dns_reply(&self, query: &[u8], udp: bool) -> io::Result<Vec<u8>> {
        use hickory_proto::op::{Message, MessageType, ResponseCode};
        let resolver = self
            .snapshot
            .resolver
            .as_ref()
            .ok_or_else(|| invalid("missing DNS resolver"))?;
        let result = if udp {
            resolver.exchange_udp(query, self.mode, self).await
        } else {
            resolver.exchange(query, self.mode, self).await
        };
        match result {
            Ok(v) => Ok(v),
            Err(_) => {
                let req =
                    Message::from_vec(query).map_err(|_| invalid("malformed DNS question"))?;
                let mut r = Message::new();
                r.set_id(req.id())
                    .set_message_type(MessageType::Response)
                    .set_recursion_desired(req.recursion_desired())
                    .set_recursion_available(true)
                    .set_response_code(ResponseCode::ServFail);
                if let Some(q) = req.queries().first() {
                    r.add_query(q.clone());
                }
                r.to_vec().map_err(|_| invalid("cannot encode DNS failure"))
            }
        }
    }
    pub(crate) async fn dial_tag(
        &self,
        target: &Target,
        detour: Option<&str>,
    ) -> io::Result<Stream> {
        let out = self.selected_egress(detour, "tcp")?;
        if let Some(out) = out.filter(|out| out.kind != "direct") {
            return dial_proxy(
                self,
                out,
                target,
                false,
                tokio::time::Instant::now() + crate::engine::DEADLINE,
            )
            .await;
        }
        let peers = self
            .direct_ips(out, &target.host)
            .await?
            .into_iter()
            .map(|ip| SocketAddr::new(ip, target.port));
        Ok(Box::new(
            self.snapshot
                .egress
                .tcp(peers, out.map(|o| o.tcp_options).unwrap_or_default())
                .await?,
        ))
    }
    fn egress(&self, detour: Option<&str>, network: &str) -> io::Result<Option<&Outbound>> {
        Ok(self
            .selected_egress(detour, network)?
            .filter(|out| out.kind != "direct"))
    }
    fn selected_egress(
        &self,
        detour: Option<&str>,
        network: &str,
    ) -> io::Result<Option<&Outbound>> {
        let Some(tag) = detour else {
            return Ok(None);
        };
        let index = self
            .snapshot
            .resolve_outbound(tag, network, &self.choices, |_| {})?;
        let out = &self.snapshot.cfg.outbounds[index];
        match out.kind.as_str() {
            "block" => Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "DNS detour blocked",
            )),
            _ if out.network.is_empty() || out.network == network => Ok(Some(out)),
            _ => Err(invalid("unsupported DNS network for detour")),
        }
    }
}

impl crate::engine::Shared {
    pub(crate) async fn serve_dns_tcp(
        &self,
        mut stream: tokio::io::DuplexStream,
    ) -> io::Result<()> {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let mut query = Vec::new();
        loop {
            let len = stream.read_u16().await?;
            query.resize(usize::from(len), 0);
            stream.read_exact(&mut query).await?;
            // URLTest can change the detour without closing this connection.
            // Each question must use the corresponding DNS cache generation.
            let reply = self.context().dns_reply(&query, false).await?;
            stream
                .write_u16(
                    u16::try_from(reply.len()).map_err(|_| invalid("oversize DNS response"))?,
                )
                .await?;
            stream.write_all(&reply).await?;
        }
    }
}

pub(crate) async fn dial_proxy_resolved(
    ctx: &Context,
    out: &Outbound,
    target: &Target,
    addresses: &[IpAddr],
    allow_fast_open: bool,
    deadline: tokio::time::Instant,
) -> io::Result<Stream> {
    if addresses.is_empty() {
        return dial_proxy(ctx, out, target, allow_fast_open, deadline).await;
    }
    // Fail over only while establishing the carrier. Once a stream is
    // returned, a later error must never cause a replay of caller data.
    if let [ip] = addresses {
        let concrete = Target::from_socket(SocketAddr::new(*ip, target.port))?;
        return dial_proxy(ctx, out, &concrete, allow_fast_open, deadline).await;
    }
    crate::platform::try_addresses(
        addresses.iter().copied(),
        deadline,
        |ip, until| async move {
            let concrete = Target::from_socket(SocketAddr::new(ip, target.port))?;
            dial_proxy(ctx, out, &concrete, false, until).await
        },
    )
    .await
}

async fn dial_proxy(
    ctx: &Context,
    out: &Outbound,
    target: &Target,
    allow_fast_open: bool,
    until: tokio::time::Instant,
) -> io::Result<Stream> {
    match out.kind.as_str() {
        "socks" => {
            let s = ctx.endpoint_tcp(out).await?;
            Ok(Box::new(
                crate::wire::socks_client(s, target, &out.username, &out.password).await?,
            ))
        }
        "vless" => out.dial_vless(ctx, target, vless::Command::Tcp).await,
        "hysteria2" => Ok(Box::new(
            ctx.snapshot
                .hy_tcp(ctx, out, target, allow_fast_open && out.fast_open, until)
                .await?,
        )),
        _ => Err(invalid("unsupported TCP outbound")),
    }
}
impl DnsDial for Context {
    fn epoch(&self) -> u64 {
        self.epoch
    }
    fn refresh(&self, refresh: crate::dns::Refresh) -> bool {
        if self.snapshot.refresh_stop.is_cancelled() {
            return false;
        }
        let ctx = self.clone();
        self.snapshot.refresh_tasks.spawn(async move {
            if let Some(resolver) = &ctx.snapshot.resolver {
                tokio::select! {
                    _=ctx.snapshot.refresh_stop.cancelled()=>{},
                    _=resolver.refresh_wire(refresh,&ctx)=>{},
                }
            }
        });
        true
    }
    async fn physical_servers(
        &self,
        question: &str,
        raw: bool,
    ) -> io::Result<Option<Vec<crate::platform::NameServer>>> {
        self.snapshot.egress.physical_dns(question, raw).await
    }
    fn bootstrap<'a>(
        &'a self,
        name: &'a str,
        r: &'a crate::config::ResolverRef,
    ) -> futures_util::future::BoxFuture<'a, io::Result<Vec<IpAddr>>> {
        Box::pin(async move {
            let resolver = self
                .snapshot
                .resolver
                .as_ref()
                .ok_or_else(|| invalid("missing bootstrap DNS resolver"))?;
            resolver
                .lookup_with_strategy(
                    name,
                    Some(r.tag()),
                    self.mode,
                    self.epoch,
                    r.strategy(),
                    self,
                )
                .await
        })
    }
    async fn tcp(
        &self,
        destination: SocketAddr,
        detour: Option<&str>,
        until: tokio::time::Instant,
    ) -> io::Result<Stream> {
        match self.egress(detour, "tcp")? {
            None => Ok(Box::new(
                self.snapshot
                    .egress
                    .tcp([destination], Default::default())
                    .await?,
            )),
            Some(out) => {
                dial_proxy(self, out, &Target::from_socket(destination)?, false, until).await
            }
        }
    }
    async fn udp(
        &self,
        destination: SocketAddr,
        detour: Option<&str>,
        request: &[u8],
        until: tokio::time::Instant,
    ) -> io::Result<Vec<u8>> {
        let Some(out) = self.egress(detour, "udp")? else {
            return self
                .snapshot
                .egress
                .dns_datagram(destination, request)
                .await;
        };
        let dst = Target::from_socket(destination)?;
        match out.kind.as_str() {
            "vless" => {
                let mut stream = out.dial_vless(self, &dst, vless::Command::Udp).await?;
                if out.tls.reality.is_some() {
                    vless::reality::write_xudp(&mut stream, &dst.host, dst.port, request, true)
                        .await?;
                    let (source, reply) = vless::reality::read_xudp_from(&mut stream).await?;
                    if let Some((host, port)) = source
                        && (host.parse::<IpAddr>().ok() != Some(destination.ip())
                            || port != destination.port())
                    {
                        return Err(invalid("unexpected DNS responder"));
                    }
                    Ok(reply)
                } else {
                    vless::write_packet(&mut stream, request).await?;
                    vless::read_packet(&mut stream).await
                }
            }
            "hysteria2" => {
                let mut udp = self.snapshot.hy_udp(self, out, until).await?;
                udp.send(&dst.authority(), request)?;
                let (source, reply) = udp.recv().await?;
                if source.parse::<SocketAddr>().ok() != Some(destination) {
                    return Err(invalid("unexpected DNS responder"));
                }
                Ok(reply)
            }
            _ => Err(invalid("unsupported UDP DNS detour")),
        }
    }
}
