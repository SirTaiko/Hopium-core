use std::{
    collections::HashMap,
    io,
    net::SocketAddr,
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncWrite},
    net::{TcpListener, TcpStream},
    sync::{Notify, watch},
    time::timeout,
};
use tokio_util::{sync::CancellationToken, task::TaskTracker};

use crate::config::Inbound;
#[cfg(any(feature = "tun", feature = "hysteria2-inbound"))]
use crate::config::InboundKind;
use crate::config::OutboundKind;
use crate::meter::{Counters, Meter};
use crate::{
    Config,
    config::{Optimisation, Outbound},
    vless,
    wire::{Target, invalid},
};
use hopium_hysteria2 as hy;
use tracing::Instrument;
pub(crate) const DEADLINE: Duration = Duration::from_secs(10);
pub(crate) const UDP_IDLE: Duration = Duration::from_secs(60);
pub(crate) trait IoStream: AsyncRead + AsyncWrite + Unpin + Send + std::any::Any {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send + 'static> IoStream for T {}
pub(crate) type Stream = Box<dyn IoStream>;
mod hysteria_pool;
#[cfg(target_os = "linux")]
mod local;
#[cfg(target_os = "linux")]
mod vision_executor;
use hysteria_pool::Pool;

pub(crate) struct Snapshot {
    pub refresh_tasks: TaskTracker,
    pub refresh_stop: CancellationToken,
    pub sets: crate::ruleset::Table,
    owners: crate::process::Owners,
    pub egress: crate::platform::Egress,
    pub cfg: Config,
    clients: HashMap<String, Pool>,
    #[cfg(target_os = "linux")]
    pooled_loopback: bool,
    pub groups: HashMap<String, crate::urltest::Group>,
    pub resolver: Option<crate::dns::Resolver>,
}
impl Snapshot {
    // Four independent send windows could otherwise retain 64 MiB on a
    // single client outbound. Use the existing 32 MiB group for the primary
    // and its siblings. A strict single-session client keeps its usual path.
    #[cfg(any(target_os = "linux", windows))]
    fn share_upload_budget(cfg: &Config) -> bool {
        cfg.hy_clients.len() > 1
            || (cfg.optimisation == Optimisation::Client
                && cfg
                    .outbounds
                    .iter()
                    .any(|out| out.allow_hy_tcp_pool(cfg.optimisation)))
    }

    // Only the proxy TCP relay can enter network-upload admission. A
    // configured transport without a path from any routing action cannot
    // supply its required upload and download. Include every branch of a
    // selector or URL test, even when it isn't the current choice.
    #[cfg(all(target_os = "linux", feature = "hysteria2-network-upload"))]
    fn network_routes(cfg: &Config) -> usize {
        use crate::options::Action;

        // The configuration has already validated tags and group edges.
        // Predicates may change with the destination or current mode.
        let mut pending = Vec::new();
        let mut seen = vec![false; cfg.outbounds.len()];
        let mut enqueue = |pending: &mut Vec<usize>, tag: &str| {
            let index = cfg.indices[tag];
            if !std::mem::replace(&mut seen[index], true) {
                pending.push(index);
            }
        };
        enqueue(&mut pending, &cfg.route.default);
        for rule in &cfg.route.rules {
            if let Action::Route(tag) = &rule.action {
                enqueue(&mut pending, tag);
            }
        }

        let mut routes = 0;
        while let Some(index) = pending.pop() {
            let outbound = &cfg.outbounds[index];
            match outbound.kind {
                OutboundKind::Hysteria2 => routes += 1,
                OutboundKind::Selector | OutboundKind::UrlTest => {
                    for member in &outbound.outbounds {
                        enqueue(&mut pending, member);
                    }
                }
                _ => {}
            }
        }
        routes
    }

    // A mixed or wildcard listener can also accept loopback producers.
    // Keep a single policy per configuration and never pin receive buffers.
    #[cfg(all(target_os = "linux", feature = "hysteria2-network-upload"))]
    fn network_sources(cfg: &Config) -> bool {
        cfg.optimisation == Optimisation::Client
            && cfg.hy_clients.len() > 1
            && cfg
                .outbounds
                .iter()
                .filter(|o| o.kind == OutboundKind::Hysteria2)
                .all(crate::config::Outbound::unlimited_bandwidth)
            && !cfg.inbounds.is_empty()
            && cfg.inbounds.iter().all(|i| {
                let ip = i.addr().ip().to_canonical();
                matches!(i.kind, crate::config::InboundKind::Proxy(_))
                    && !ip.is_loopback()
                    && !ip.is_unspecified()
            })
    }

    // A single shared FIFO must not give different read sizes to
    // loopback and network producers on a mixed application listener.
    // Keep this decision scoped to the current configuration revision.
    #[cfg(target_os = "linux")]
    fn use_pooled_loopback(cfg: &Config) -> bool {
        cfg.pooled_loopback
            && cfg.hy_clients.len() == 1
            && Self::share_upload_budget(cfg)
            && !cfg.inbounds.is_empty()
            && cfg.inbounds.iter().all(|i| {
                matches!(i.kind, crate::config::InboundKind::Proxy(_))
                    && i.addr().ip().to_canonical().is_loopback()
            })
    }

    async fn prepare_sets(
        self: &Arc<Self>,
        choices: Arc<HashMap<String, String>>,
        mode: &'static str,
        epoch: u64,
    ) -> io::Result<Vec<crate::ruleset::PendingSet>> {
        let ctx = crate::resolve::Context {
            snapshot: self.clone(),
            choices,
            mode,
            epoch,
        };
        self.sets.prepare(&ctx).await
    }

    fn new(
        mut cfg: Config,
        egress: crate::platform::Egress,
        refresh_tasks: TaskTracker,
    ) -> io::Result<Self> {
        // A cloned Config may start independent engines. Share no TLS
        // session state between them, even when both start concurrently.
        #[cfg(any(target_os = "linux", windows))]
        let upload_group = Self::share_upload_budget(&cfg).then(|| {
            #[cfg(all(target_os = "linux", feature = "hysteria2-network-upload"))]
            if Self::network_sources(&cfg) {
                return hy::UploadGroup::network_sources(Self::network_routes(&cfg));
            }
            hy::UploadGroup::default()
        });
        #[cfg(target_os = "linux")]
        let pooled_loopback = Self::use_pooled_loopback(&cfg);
        let clients = std::mem::take(&mut cfg.hy_clients)
            .into_iter()
            .map(|(tag, prepared)| {
                let client = match Arc::into_inner(prepared) {
                    Some(client) => client,
                    None => {
                        let index = cfg.indices[&tag];
                        cfg.outbounds[index]
                            .hy_client(&format!("$/outbounds/{index}"))
                            .map_err(io::Error::other)?
                    }
                };
                #[cfg(any(target_os = "linux", windows))]
                let client = match &upload_group {
                    Some(group) => client.with_upload_group(group.clone()),
                    None => client,
                };
                Ok((tag, Pool::new(client)))
            })
            .collect::<io::Result<_>>()?;
        // Hot reload retains the bound listeners.
        #[cfg(feature = "hysteria2-inbound")]
        cfg.hy_servers.clear();
        let groups = cfg
            .outbounds
            .iter()
            .filter_map(|o| {
                o.url_test
                    .as_ref()
                    .map(|options| (o.tag.clone(), crate::urltest::Group::new(options.clone())))
            })
            .collect();
        Ok(Self {
            sets: crate::ruleset::Table::new(&cfg.route.rule_set),
            owners: Default::default(),
            refresh_tasks,
            refresh_stop: CancellationToken::new(),
            egress,
            groups,
            resolver: cfg
                .dns
                .clone()
                .or_else(|| {
                    egress
                        .managed()
                        .then(|| Arc::new(crate::dns::DnsConfig::system()))
                })
                .map(|config| crate::dns::Resolver::new(config, cfg.optimisation))
                .transpose()?,
            cfg,
            clients,
            #[cfg(target_os = "linux")]
            pooled_loopback,
        })
    }
    /// Traffic, DNS detours and rule-set downloads must follow the same
    /// selectors. Only ordinary flows retain the group path for cancellation.
    pub(crate) fn resolve_outbound(
        &self,
        tag: &str,
        network: &str,
        choices: &HashMap<String, String>,
        mut visit: impl FnMut(&str),
    ) -> io::Result<usize> {
        let cfg = &self.cfg;
        let mut index = *cfg
            .indices
            .get(tag)
            .ok_or_else(|| invalid("unknown outbound"))?;
        loop {
            let out = &cfg.outbounds[index];
            match out.kind {
                OutboundKind::Selector => {
                    visit(&out.tag);
                    index = cfg.indices[selected(out, choices)];
                }
                OutboundKind::UrlTest => {
                    visit(&out.tag);
                    index = self.groups[&out.tag].choice(self, out, network)?;
                }
                _ => return Ok(index),
            }
        }
    }

    pub async fn hy_tcp(
        &self,
        ctx: &crate::resolve::Context,
        out: &Outbound,
        target: &Target,
        fast_open: bool,
        until: tokio::time::Instant,
    ) -> io::Result<hy::Stream> {
        self.clients[&out.tag]
            .open_tcp(ctx, out, &target.authority(), fast_open, until)
            .await
    }

    pub async fn hy_udp(
        &self,
        ctx: &crate::resolve::Context,
        out: &Outbound,
        until: tokio::time::Instant,
    ) -> io::Result<hy::UdpSession> {
        let pool = &self.clients[&out.tag];
        let client = pool.acquire(ctx, out, until).await?;
        match client.open_udp() {
            Err(_) if client.is_closed() => pool.acquire(ctx, out, until).await?.open_udp(),
            result => result,
        }
    }
}
impl Outbound {
    pub async fn dial_vless(
        &self,
        ctx: &crate::resolve::Context,
        dst: &Target,
        command: vless::Command,
    ) -> io::Result<Stream> {
        #[cfg(windows)]
        let started = std::time::Instant::now();
        let client = self
            .vless
            .as_ref()
            .ok_or_else(|| invalid("missing VLESS client settings"))?;
        let stream = ctx.endpoint_tcp(self).await?;
        if let Some(reality) = &client.reality {
            #[cfg(windows)]
            if ctx.snapshot.cfg.optimisation == Optimisation::Client {
                vless::reality::tune_send_buffer(
                    &socket2::SockRef::from(&stream),
                    command,
                    started.elapsed(),
                );
            }
            Ok(Box::new(
                vless::reality::connect(
                    stream,
                    reality,
                    &client.user,
                    command,
                    &dst.host,
                    dst.port,
                )
                .await?,
            ))
        } else {
            Ok(Box::new(
                vless::client(stream, &client.user, command, &dst.host, dst.port).await?,
            ))
        }
    }
}
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub enum Mode {
    #[default]
    Rule,
    Direct,
}
impl Mode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Rule => "Rule",
            Self::Direct => "Direct",
        }
    }
}

/// Optional state to commit with a configuration or on the current revision.
#[derive(Clone, Debug, Default)]
pub struct Control {
    pub mode: Option<Mode>,
    pub selectors: HashMap<String, String>,
    pub close_connections: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GroupStatus {
    pub tag: String,
    pub kind: &'static str,
    pub members: Vec<String>,
    /// Configured or currently chosen member for TCP.
    pub selected: Option<String>,
    pub selected_udp: Option<String>,
    pub delays: HashMap<String, Duration>,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RouteTraffic {
    pub direct_upload: u64,
    pub direct_download: u64,
    pub proxy_upload: u64,
    pub proxy_download: u64,
}

fn validate_choices(cfg: &Config, choices: &HashMap<String, String>) -> io::Result<()> {
    for (tag, member) in choices {
        cfg.indices
            .get(tag)
            .map(|&i| &cfg.outbounds[i])
            .filter(|out| out.kind == OutboundKind::Selector && out.outbounds.contains(member))
            .ok_or_else(|| invalid("unknown selector or member"))?;
    }
    Ok(())
}

fn selected<'a>(out: &'a Outbound, choices: &'a HashMap<String, String>) -> &'a str {
    // Every published or staged choice was checked against this configuration.
    if let Some(member) = choices.get(&out.tag) {
        member
    } else if out.default.is_empty() {
        &out.outbounds[0]
    } else {
        &out.default
    }
}

fn effective_choices(
    cfg: &Config,
    previous: &Arc<HashMap<String, String>>,
    overrides: &HashMap<String, String>,
) -> Arc<HashMap<String, String>> {
    let valid = |(tag, choice): (&String, &String)| {
        cfg.indices
            .get(tag)
            .map(|&i| &cfg.outbounds[i])
            .is_some_and(|o| o.kind == OutboundKind::Selector && o.outbounds.contains(choice))
    };
    if overrides.is_empty() && previous.iter().all(valid) {
        return previous.clone();
    }
    let choices = previous
        .iter()
        .filter(|&(tag, member)| !overrides.contains_key(tag) && valid((tag, member)))
        .chain(overrides)
        .map(|(tag, member)| (tag.clone(), member.clone()))
        .collect();
    Arc::new(choices)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Status {
    pub generation: u64,
    pub running: bool,
    pub revision: u64,
    pub connections: usize,
    pub mode: Mode,
}
#[derive(Debug, Clone)]
pub struct ConnectionInfo {
    pub id: u64,
    pub revision: u64,
    pub inbound: String,
    pub outbound: String,
    pub network: &'static str,
    pub sent_bytes: u64,
    pub received_bytes: u64,
}
struct Active {
    info: ConnectionInfo,
    hijacked_dns: bool,
    bytes: Arc<Counters>,
    selectors: Vec<String>,
    cancel: CancellationToken,
}
struct Live {
    snapshot: Arc<Snapshot>,
    generation: u64,
    running: bool,
    revision: u64,
    probes: CancellationToken,
    network_changed: CancellationToken,
    choices: Arc<HashMap<String, String>>,
    epoch: u64,
    mode: Mode,
    next: u64,
    admitted: usize,
    connections: HashMap<u64, Active>,
}
impl Live {
    fn change_controls(
        &mut self,
        next: &Config,
        choices: Arc<HashMap<String, String>>,
        mode: Mode,
        close_all: bool,
        reload: bool,
    ) {
        let previous = &self.snapshot.cfg;
        let interrupted: Vec<_> = next
            .outbounds
            .iter()
            .filter(|out| {
                out.kind == OutboundKind::Selector
                    && out.interrupt_exist_connections
                    && previous
                        .indices
                        .get(&out.tag)
                        .map(|&i| &previous.outbounds[i])
                        .is_some_and(|old| {
                            old.kind == OutboundKind::Selector
                                && selected(old, &self.choices) != selected(out, &choices)
                        })
            })
            .map(|out| &out.tag)
            .collect();
        let dns_context_changed =
            reload || mode != self.mode || !Arc::ptr_eq(&self.choices, &choices);
        for flow in self.connections.values() {
            if close_all
                || (dns_context_changed && flow.hijacked_dns)
                || interrupted.iter().any(|tag| flow.selectors.contains(tag))
            {
                flow.cancel.cancel();
            }
        }
        #[cfg(all(windows, feature = "tun"))]
        if (mode != self.mode || next.dns != previous.dns)
            && next.inbounds.iter().any(|i| {
                i.kind == InboundKind::Tun && i.dns_mode != crate::options::TunDns::Disabled
            })
            && crate::platform::flush_dns_cache().is_err()
        {
            tracing::warn!("could not clear the Windows DNS resolver cache");
        }
        self.mode = mode;
        self.choices = choices;
    }
    fn advance_network(&mut self) {
        self.epoch += 1;
        std::mem::take(&mut self.network_changed).cancel();
    }

    fn context(&self) -> crate::resolve::Context {
        crate::resolve::Context {
            snapshot: self.snapshot.clone(),
            choices: self.choices.clone(),
            mode: self.mode.as_str(),
            epoch: self.epoch,
        }
    }
    fn status(&self) -> Status {
        Status {
            generation: self.generation,
            running: self.running,
            revision: self.revision,
            connections: self.connections.len(),
            mode: self.mode,
        }
    }
    fn resolve_group(&self, tag: &str, network: &str) -> io::Result<(Option<usize>, Vec<String>)> {
        let mut selectors = Vec::new();
        let index = self
            .snapshot
            .resolve_outbound(tag, network, &self.choices, |name| {
                selectors.push(name.to_owned())
            })?;
        let out = &self.snapshot.cfg.outbounds[index];
        if out.kind == OutboundKind::Block || !out.supports(network) {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "outbound rejected",
            ));
        }
        Ok((Some(index), selectors))
    }
}

pub(crate) struct Shared {
    live: Mutex<Live>,
    state: watch::Sender<Status>,
    listener_failures: watch::Sender<Vec<(String, io::ErrorKind)>>,
    stop: CancellationToken,
    pub tasks: TaskTracker,
    slot_available: Notify,
    pub udp_queue_drops: crate::datagram::UdpQueueDrops,
    direct: Arc<Counters>,
    proxied: Arc<Counters>,
}

pub(crate) struct Slot(Arc<Shared>);

impl Slot {
    pub(crate) fn shared(&self) -> &Arc<Shared> {
        &self.0
    }
}

impl Drop for Slot {
    fn drop(&mut self) {
        self.0.live.lock().unwrap().admitted -= 1;
        self.0.slot_available.notify_one();
    }
}

impl Shared {
    fn active(
        snapshot: Arc<Snapshot>,
        tasks: TaskTracker,
        mode: Mode,
        choices: Arc<HashMap<String, String>>,
    ) -> (Arc<Self>, CancellationToken) {
        static GENERATION: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
        let probes = CancellationToken::new();
        let live = Live {
            snapshot,
            generation: GENERATION.fetch_add(1, std::sync::atomic::Ordering::Relaxed),
            running: true,
            revision: 1,
            probes: probes.clone(),
            network_changed: CancellationToken::new(),
            choices,
            epoch: 0,
            mode,
            next: 1,
            admitted: 0,
            connections: HashMap::new(),
        };
        let shared = Arc::new(Self {
            state: watch::channel(live.status()).0,
            listener_failures: watch::channel(Vec::new()).0,
            live: Mutex::new(live),
            stop: CancellationToken::new(),
            tasks,
            slot_available: Notify::new(),
            udp_queue_drops: crate::datagram::UdpQueueDrops::default(),
            direct: Arc::default(),
            proxied: Arc::default(),
        });
        (shared, probes)
    }

    fn request_stop(&self) {
        self.stop_locked(&mut self.live.lock().unwrap());
    }

    // Reload already holds Live. Publish before waking wait_stopped() or
    // cancelling flows, whose Drop also publishes a connection count.
    fn stop_locked(&self, live: &mut Live) {
        if !live.running {
            return;
        }
        live.running = false;
        self.state.send_replace(live.status());
        live.snapshot.refresh_stop.cancel();
        live.probes.cancel();
        // An embedder may keep the stopped Engine alive. Release idle
        // primaries and cancel their in-progress dials on internal stops
        // too. Pool::clear does not acquire Live or wait for stream tasks.
        for pool in live.snapshot.clients.values() {
            pool.clear();
        }
        self.stop.cancel();
    }

    #[cfg(feature = "tun")]
    async fn supervise_tun(&self, run: impl Future<Output = io::Result<()>>) {
        let result = tokio::select! {
            _ = self.stop.cancelled() => return,
            result = run => result,
        };
        if let Err(e) = result {
            tracing::error!(kind = ?e.kind(), "TUN stopped");
        }
        self.request_stop();
    }

    /// Roll back every already-applied change, even if a previous restore
    /// failed. BrokenPipe from the platform means its own rollback failed.
    #[cfg(feature = "tun")]
    fn publish_with_tuns<T>(
        &self,
        live: &mut Live,
        updates: &[T],
        apply: impl Fn(&T) -> io::Result<()>,
        restore: impl Fn(&T) -> io::Result<()>,
        publish: impl FnOnce() -> io::Result<()>,
    ) -> io::Result<()> {
        let mut applied = 0;
        let result = updates.iter().try_for_each(|update| {
            apply(update)?;
            applied += 1;
            Ok::<_, io::Error>(())
        });
        let mut lost = matches!(&result, Err(e) if e.kind() == io::ErrorKind::BrokenPipe);
        result.and_then(|()| publish()).inspect_err(|_| {
            for update in updates[..applied].iter().rev() {
                if restore(update).is_err() {
                    tracing::error!("failed to restore TUN policy");
                    lost = true;
                }
            }
            if lost {
                self.stop_locked(live);
            }
        })
    }

    pub(crate) fn context(&self) -> crate::resolve::Context {
        self.live.lock().unwrap().context()
    }

    pub(crate) fn optimisation(&self) -> Optimisation {
        self.live.lock().unwrap().snapshot.cfg.optimisation
    }

    pub(crate) fn try_slot(self: &Arc<Self>) -> Option<Slot> {
        // Count existing admissions against the current profile, even across
        // reloads. A lower limit drains naturally as sessions finish.
        let mut live = self.live.lock().unwrap();
        if !live.running || live.admitted >= live.snapshot.cfg.optimisation.connection_slots() {
            return None;
        }
        live.admitted += 1;
        Some(Slot(self.clone()))
    }

    async fn acquire_slot(self: &Arc<Self>) -> Slot {
        loop {
            let available = self.slot_available.notified();
            tokio::pin!(available);
            available.as_mut().enable();
            if let Some(slot) = self.try_slot() {
                return slot;
            }
            available.await;
        }
    }

    #[cfg(feature = "vless-inbound")]
    pub async fn cover_tcp(&self, host: &str, port: u16) -> io::Result<TcpStream> {
        let ctx = self.context();
        let ips = ctx.direct_ips(None, host).await?;
        ctx.snapshot
            .egress
            .tcp(
                ips.into_iter().map(|ip| SocketAddr::new(ip, port)),
                Default::default(),
            )
            .await
    }

    fn start_probes(self: &Arc<Self>, snapshot: &Arc<Snapshot>, token: &CancellationToken) {
        for spec in snapshot.sets.remote(&snapshot.cfg.route.rule_set) {
            let (spec, snap, owner, cancel) =
                (spec.clone(), snapshot.clone(), self.clone(), token.clone());
            self.tasks.spawn(async move {
                let worker = async {
                    let mut wait = snap.sets.due(&spec);
                    loop {
                        tokio::time::sleep(wait).await;
                        let (ctx,changed)={let live=owner.live.lock().unwrap();(live.context(),live.network_changed.clone())};
                        if !Arc::ptr_eq(&ctx.snapshot,&snap) {break;}
                        let prepared=tokio::select!{biased;_=changed.cancelled()=>{wait=Duration::ZERO;continue;},r=crate::ruleset::Table::fetch(&ctx,&spec)=>r};
                        let live=owner.live.lock().unwrap();
                        if !Arc::ptr_eq(&live.snapshot,&snap) || owner.stop.is_cancelled(){break;}
                        if changed.is_cancelled(){wait=Duration::ZERO;continue;}
                        wait=match prepared.and_then(|set|snap.sets.publish([set])) {
                            Ok(())=>snap.sets.due(&spec),Err(_)=>{tracing::warn!("rule-set refresh failed; retaining previous data");snap.sets.retry(&spec)}
                        };
                    }
                };
                tokio::select! {_=owner.stop.cancelled()=>{},_=cancel.cancelled()=>{},_=worker=>{}}
            });
        }
        for tag in snapshot.groups.keys() {
            let tag = tag.clone();
            let owner = self.clone();
            let snap = snapshot.clone();
            let cancel = token.clone();
            self.tasks.spawn(async move {
                let group = &snap.groups[&tag];
                let outbound = &snap.cfg.outbounds[snap.cfg.indices[&tag]];
                let worker = async {
                    loop {
                        let (ctx, changed) = {
                            let live = owner.live.lock().unwrap();
                            (live.context(), live.network_changed.clone())
                        };
                        if !Arc::ptr_eq(&ctx.snapshot, &snap) {
                            break;
                        }
                        // A mode or selector change can invalidate even the very
                        // first measurement. Retry before entering the idle wait.
                        let result = tokio::select! {
                            biased;
                            _ = changed.cancelled() => continue,
                            result = group.measure(&ctx, outbound) => result,
                        };
                        {
                            let mut live = owner.live.lock().unwrap();
                            if !Arc::ptr_eq(&live.snapshot, &snap) {
                                break;
                            }
                            if changed.is_cancelled() {
                                continue;
                            }
                            let (tcp, udp) = group.update(&snap, outbound, result);
                            if tcp || udp {
                                live.advance_network();
                                if outbound.interrupt_exist_connections {
                                    for active in live.connections.values().filter(|a| {
                                        a.selectors.contains(&tag)
                                            && ((tcp && a.info.network == "tcp")
                                                || (udp && a.info.network == "udp"))
                                    }) {
                                        active.cancel.cancel();
                                    }
                                }
                            }
                        }
                        group.wait_next().await;
                    }
                };
                tokio::select! {_=owner.stop.cancelled()=>{},_=cancel.cancelled()=>{},_=worker=>{}}
            });
        }
    }
    pub async fn flow(
        self: &Arc<Self>,
        inbound: &str,
        dst: &Target,
        network: &'static str,
        forced: Option<&str>,
    ) -> io::Result<Flow> {
        self.flow_with(
            inbound,
            dst,
            network,
            forced,
            None,
            &mut crate::sniff::Found::default(),
        )
        .await
    }
    pub async fn flow_with(
        self: &Arc<Self>,
        inbound: &str,
        dst: &Target,
        network: &'static str,
        forced: Option<&str>,
        peer: Option<crate::process::Peer>,
        source: &mut dyn crate::sniff::Source,
    ) -> io::Result<Flow> {
        tokio::select! {_=self.stop.cancelled()=>Err(io::Error::other("engine stopped")),r=timeout(DEADLINE,self.route_flow(inbound,dst,network,forced,peer,source))=>r.inspect_err(|_|hy::diagnostics::expired("engine.route"))?}
    }
    async fn route_flow(
        self: &Arc<Self>,
        inbound: &str,
        dst: &Target,
        network: &'static str,
        forced: Option<&str>,
        peer: Option<crate::process::Peer>,
        source: &mut dyn crate::sniff::Source,
    ) -> io::Result<Flow> {
        let mut process = None;
        let dst_ip = dst.host.parse::<std::net::IpAddr>().ok();
        loop {
            let ctx = self.context();
            let (target, target_ip) = if let (Some(ip), Some(resolver)) =
                (dst_ip, &ctx.snapshot.resolver)
                && let Some(host) = resolver.reverse(ip).await?
            {
                let ip = host.parse().ok();
                (
                    Target {
                        host,
                        port: dst.port,
                    },
                    ip,
                )
            } else {
                (dst.clone(), dst_ip)
            };
            let cfg = &ctx.snapshot.cfg;
            let mut tag = Some(forced.unwrap_or(&cfg.route.default));
            let mut addresses = vec![];
            let hijack = forced.is_none()
                && dst.port == 53
                && cfg.inbounds.iter().any(|e| {
                    e.tag == inbound
                        && e.dns_mode == crate::options::TunDns::Hijack
                        && (e.hijack_by_port
                            || dst_ip.is_some_and(|ip| e.dns_address.contains(&ip)))
                });
            if hijack {
                tag = None;
            } else if forced.is_none() && !cfg.route.rules.is_empty() {
                let set_view = ctx.snapshot.sets.view();
                let mut found = crate::sniff::Found::default();
                let domain = target_ip.is_none().then(|| {
                    let host = target.host.trim_end_matches('.');
                    if host.bytes().any(|c| c.is_ascii_uppercase()) {
                        std::borrow::Cow::Owned(host.to_ascii_lowercase())
                    } else {
                        std::borrow::Cow::Borrowed(host)
                    }
                });
                for rule in &cfg.route.rules {
                    let facts = crate::route::Facts {
                        inbound,
                        domain: found.domain.as_deref().or(domain.as_deref()),
                        port: target.port,
                        network,
                        mode: ctx.mode,
                        addresses: if target_ip.is_some() {
                            target_ip.as_slice()
                        } else {
                            &addresses
                        },
                        protocol: found.protocol,
                        sets: &set_view,
                    };
                    let matched = match rule.predicate.matches(&facts, process.as_ref()) {
                        Some(result) => result,
                        None => {
                            process = Some(match peer {
                                Some(peer) => ctx.snapshot.owners.name(peer).await,
                                None => None,
                            });
                            rule.predicate
                                .matches(&facts, process.as_ref())
                                .expect("owner lookup completed")
                        }
                    };
                    if !matched {
                        continue;
                    }
                    use crate::options::Action;
                    match &rule.action {
                        Action::Sniff { protocols, timeout } => {
                            if found.protocol.is_empty() {
                                found = source.sniff(protocols, *timeout).await?;
                            }
                        }
                        Action::HijackDns => {
                            tag = None;
                            break;
                        }
                        Action::Reject => {
                            return Err(io::Error::new(
                                io::ErrorKind::PermissionDenied,
                                "route rejected",
                            ));
                        }
                        Action::Resolve { server, strategy } if target_ip.is_none() => {
                            let server = server.as_deref();
                            addresses = ctx
                                .snapshot
                                .resolver
                                .as_ref()
                                .ok_or_else(|| invalid("missing resolver"))?
                                .lookup_with_strategy(
                                    &target.host,
                                    server,
                                    ctx.mode,
                                    ctx.epoch,
                                    *strategy,
                                    &ctx,
                                )
                                .await?;
                        }
                        Action::Resolve { .. } => {}
                        Action::Route(outbound) => {
                            tag = Some(outbound);
                            break;
                        }
                    }
                }
            }
            let mut live = self.live.lock().unwrap();
            if self.stop.is_cancelled() {
                return Err(io::Error::other("engine stopped"));
            }
            if live.connections.len() >= live.snapshot.cfg.optimisation.max_flows() {
                return Err(io::Error::other("connection limit"));
            }
            if !Arc::ptr_eq(&ctx.snapshot, &live.snapshot) || ctx.epoch != live.epoch {
                continue;
            }
            let (index, selectors) = match tag {
                Some(tag) => live.resolve_group(tag, network)?,
                None => (None, Vec::new()),
            };
            let id = live.next;
            live.next += 1;
            let cancel = self.stop.child_token();
            let bytes: Arc<Counters> = Arc::default();
            let info = ConnectionInfo {
                id,
                sent_bytes: 0,
                received_bytes: 0,
                revision: live.revision,
                inbound: inbound.into(),
                outbound: index.map_or_else(
                    || "hijack-dns".into(),
                    |i| live.snapshot.cfg.outbounds[i].tag.clone(),
                ),
                network,
            };
            live.connections.insert(
                id,
                Active {
                    info,
                    hijacked_dns: index.is_none(),
                    bytes: bytes.clone(),
                    selectors,
                    cancel: cancel.clone(),
                },
            );
            self.state.send_replace(live.status());
            return Ok(Flow {
                bytes,
                target,
                target_ip,
                addresses,
                context: ctx,
                shared: self.clone(),
                snapshot: live.snapshot.clone(),
                index,
                id,
                cancel,
            });
        }
    }
}
pub(crate) struct Flow {
    pub context: crate::resolve::Context,
    pub shared: Arc<Shared>,
    pub bytes: Arc<Counters>,
    pub snapshot: Arc<Snapshot>,
    pub target: Target,
    target_ip: Option<std::net::IpAddr>,
    pub addresses: Vec<std::net::IpAddr>,
    index: Option<usize>,
    id: u64,
    pub cancel: CancellationToken,
}
#[cfg(target_os = "linux")]
fn tune_hy2_local_producer(tcp: &TcpStream) {
    // Loopback can autotune a multi-MiB receive queue before other
    // sessions join. Keep backpressure close to the local producer.
    // Leave network paths and smaller existing limits untouched.
    const LOCAL_BUFFER: usize = 64 * 1024;
    if tcp
        .local_addr()
        .is_ok_and(|a| a.ip().to_canonical().is_loopback())
        && tcp
            .peer_addr()
            .is_ok_and(|a| a.ip().to_canonical().is_loopback())
    {
        let sock = socket2::SockRef::from(tcp);
        if sock.recv_buffer_size().is_ok_and(|n| n >= LOCAL_BUFFER * 2) {
            let _ = sock.set_recv_buffer_size(LOCAL_BUFFER);
        }
    }
}

#[cfg(target_os = "linux")]
fn is_local_batch_source(tcp: &TcpStream) -> bool {
    tcp.local_addr()
        .is_ok_and(|a| a.ip().to_canonical().is_loopback())
        && tcp
            .peer_addr()
            .is_ok_and(|a| a.ip().to_canonical().is_loopback())
        && socket2::SockRef::from(tcp)
            .recv_buffer_size()
            .is_ok_and(|n| n >= 128 * 1024)
}

#[cfg(target_os = "linux")]
fn enable_local_hy2_batches(tcp: &TcpStream) -> bool {
    const SIZE: usize = 512 * 1024;
    if !is_local_batch_source(tcp) {
        return false;
    }
    let socket = socket2::SockRef::from(tcp);
    let Ok(before) = socket.recv_buffer_size() else {
        return false;
    };
    if before != SIZE * 2 && socket.set_recv_buffer_size(SIZE).is_err() {
        return false;
    }
    socket.recv_buffer_size().is_ok_and(|n| n >= SIZE)
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn large_tcp_batches_respect_smaller_existing_limits() -> io::Result<()> {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let (_client, (tcp, _)) = tokio::try_join!(
        TcpStream::connect(listener.local_addr()?),
        listener.accept()
    )?;
    let socket = socket2::SockRef::from(&tcp);
    socket.set_recv_buffer_size(8192)?;
    let limit = socket.recv_buffer_size()?;
    assert!(!enable_local_hy2_batches(&tcp));
    assert_eq!(socket.recv_buffer_size()?, limit);
    socket.set_recv_buffer_size(128 * 1024)?;
    let ok = enable_local_hy2_batches(&tcp);
    assert_eq!(ok, socket.recv_buffer_size()? >= 512 * 1024);
    Ok(())
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn hy2_local_producer_does_not_accumulate_multi_megabyte_receive_windows() -> io::Result<()> {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let _peer = TcpStream::connect(listener.local_addr()?).await?;
    let (tcp, _) = listener.accept().await?;
    let sock = socket2::SockRef::from(&tcp);
    sock.set_recv_buffer_size(192 * 1024)?;
    let large = sock.recv_buffer_size()?;
    assert!(large > 128 * 1024);
    tune_hy2_local_producer(&tcp);
    assert!(
        sock.recv_buffer_size()? <= 128 * 1024,
        "unbounded local autotuning"
    );
    sock.set_recv_buffer_size(8 * 1024)?;
    let small = sock.recv_buffer_size()?;
    tune_hy2_local_producer(&tcp);
    assert_eq!(sock.recv_buffer_size()?, small);
    Ok(())
}

impl Flow {
    pub fn out(&self) -> Option<&Outbound> {
        self.index.map(|i| &self.snapshot.cfg.outbounds[i])
    }
    pub fn traffic(&self) -> &Arc<Counters> {
        if self
            .out()
            .is_some_and(|out| out.kind == OutboundKind::Direct)
        {
            &self.shared.direct
        } else {
            &self.shared.proxied
        }
    }
    pub fn sent(&self, n: usize) {
        self.traffic().sent(n);
        self.bytes.sent(n);
    }
    pub fn received(&self, n: usize) {
        self.traffic().received(n);
        self.bytes.received(n);
    }
    pub async fn direct_ips(
        &self,
        out: &Outbound,
    ) -> io::Result<std::borrow::Cow<'_, [std::net::IpAddr]>> {
        if self.target_ip.is_some() {
            Ok(std::borrow::Cow::Borrowed(self.target_ip.as_slice()))
        } else if self.addresses.is_empty() {
            Ok(std::borrow::Cow::Owned(
                self.context
                    .direct_ips(Some(out), &self.target.host)
                    .await?,
            ))
        } else {
            Ok(std::borrow::Cow::Borrowed(&self.addresses))
        }
    }

    pub async fn open_tcp(&self) -> io::Result<Stream> {
        self.open_tcp_with_direct_setup(|_| Ok(())).await
    }

    pub async fn open_tcp_with_direct_setup(
        &self,
        setup: impl FnOnce(&TcpStream) -> io::Result<()>,
    ) -> io::Result<Stream> {
        self.dial_tcp(true, setup).await
    }

    async fn dial_tcp(
        &self,
        allow_fast_open: bool,
        setup: impl FnOnce(&TcpStream) -> io::Result<()>,
    ) -> io::Result<Stream> {
        let dst = &self.target;
        let Some(out) = self.out() else {
            let (r, w) = tokio::io::duplex(65536);
            let owner = self.shared.clone();
            let cancel = self.cancel.clone();
            self.shared.tasks.spawn(async move {
                tokio::select! {_=cancel.cancelled()=>{},_=owner.serve_dns_tcp(w)=>{}}
            });
            return Ok(Box::new(r));
        };
        let deadline = tokio::time::Instant::now() + DEADLINE.max(out.tcp_options.connect);
        let dial = async {
            if out.kind == OutboundKind::Direct {
                let peers = self.direct_ips(out).await?;
                let addrs = peers
                    .iter()
                    .copied()
                    .map(|ip| SocketAddr::new(ip, dst.port));
                let tcp = self.snapshot.egress.tcp(addrs, out.tcp_options).await?;
                setup(&tcp)?;
                return Ok(Box::new(tcp) as Stream);
            }
            crate::resolve::dial_proxy_resolved(
                &self.context,
                out,
                dst,
                &self.addresses,
                allow_fast_open,
                deadline,
            )
            .await
        };
        tokio::select! {
            _ = self.cancel.cancelled() => Err(io::Error::other("connection cancelled")),
            r = tokio::time::timeout_at(deadline, dial) => Ok(Box::new(Meter {
                stream: r.inspect_err(|_|hy::diagnostics::expired("engine.dial"))??,
                totals: self.traffic().clone(),
                session: self.bytes.clone(),
            }) as Stream),
        }
    }
    #[cfg(target_os = "linux")]
    async fn try_hysteria_relay(
        &self,
        incoming: &mut dyn IoStream,
        outgoing: &mut dyn IoStream,
    ) -> Option<io::Result<()>> {
        use crate::sniff::Replay;
        use std::any::Any;

        let meter = (outgoing as &mut dyn Any).downcast_mut::<Meter>()?;
        let source = incoming as &mut dyn Any;
        match self.out()?.kind {
            OutboundKind::Hysteria2 => {
                let local = source.downcast_mut::<Replay<TcpStream>>()?;
                let quic = (&mut *meter.stream as &mut dyn Any).downcast_mut::<hy::Stream>()?;
                // Forward short control records immediately on the local TCP
                // leg, when relaying a SOCKS5 connection.
                if let Err(error) = local.enable_nodelay() {
                    return Some(Err(error));
                }
                // This path bypasses Meter. Count accepted QUIC writes and
                // ordered QUIC reads, including the sniffed TCP prefix.
                let allowed = self.snapshot.clients.len() > 1
                    && local.plain_socket().is_some_and(|tcp| {
                        tune_hy2_local_producer(tcp);
                        is_local_batch_source(tcp)
                    });
                let pooled = self.snapshot.pooled_loopback
                    && local.plain_socket().is_some_and(is_local_batch_source);
                let busy = quic.tcp_source_batches(allowed, pooled);
                let (input, output) = local.split_for_relay();
                let input = if pooled {
                    local::Producer::pooled(input, busy)
                } else {
                    local::Producer::new(input, busy)
                };
                Some(
                    quic.relay_tcp(input, output, |n| self.sent(n), |n| self.received(n))
                        .await,
                )
            }
            #[cfg(feature = "hysteria2-inbound")]
            OutboundKind::Direct if self.snapshot.cfg.optimisation == Optimisation::Server => {
                // A server-side sniff prefix must be replayed by the normal copy
                // path. Do not start consuming QUIC a second time in that case.
                let quic = source.downcast_mut::<Replay<hy::Stream>>()?.drained_mut()?;
                let dst = (&mut *meter.stream as &mut dyn Any).downcast_mut::<TcpStream>()?;
                tune_hy2_local_producer(dst);
                let busy = quic.local_tcp_batches(is_local_batch_source(dst));
                if let Err(e) = dst.set_nodelay(true) {
                    return Some(Err(e));
                }
                // Direct traffic is counted at the destination socket, including
                // partial writes. Leave Meter in place for both directions.
                let (input, output) = tokio::io::split(local::Producer::new(meter, busy));
                Some(quic.relay_tcp(input, output, |_| {}, |_| {}).await)
            }
            _ => None,
        }
    }

    #[cfg(not(target_os = "linux"))]
    pub(crate) async fn relay(&self, incoming: impl IoStream, outgoing: Stream) -> io::Result<()> {
        self.relay_inline(incoming, outgoing).await
    }

    async fn relay_inline(
        &self,
        mut incoming: impl IoStream,
        mut outgoing: Stream,
    ) -> io::Result<()> {
        tokio::select! {
            _=self.cancel.cancelled()=>Ok(()),
            r=async {
                #[cfg(target_os = "linux")]
                if let Some(result) = self.try_hysteria_relay(&mut incoming, &mut *outgoing).await {
                    return result;
                }
                #[cfg(target_os = "linux")]
                if let Some(result) = crate::platform::splice::try_relay(self, &mut incoming, &mut *outgoing).await {
                    return result;
                }
                // Larger uploads on Windows. The reverse direction retains
                // the default buffer to keep short responses inexpensive.
                #[cfg(windows)]
                if self.snapshot.cfg.optimisation == Optimisation::Client
                    && self.out().is_some_and(|o| {
                        o.kind == OutboundKind::Hysteria2
                            || o.vision()
                    })
                {
                    return tokio::io::copy_bidirectional_with_sizes(
                        &mut incoming, &mut outgoing, 32 * 1024, 8192,
                    ).await.map(|_| ());
                }
                tokio::io::copy_bidirectional(&mut incoming, &mut outgoing).await.map(|_| ())
            }=>{
                r
            }
        }
    }
}
impl Drop for Flow {
    fn drop(&mut self) {
        let mut live = self.shared.live.lock().unwrap();
        live.connections.remove(&self.id);
        self.shared.state.send_replace(live.status());
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Apply {
    Applied(u64),
    RestartRequired,
}
#[cfg(feature = "tun")]
struct TunUpdate<'a> {
    tun: Arc<crate::tun::Control>,
    before: &'a Inbound,
    after: &'a Inbound,
}
#[cfg(feature = "tun")]
type ListenerUpdates = Vec<usize>;
#[cfg(not(feature = "tun"))]
type ListenerUpdates = ();

// One publication for the whole revision. Indices include non-HY listeners
// and stay stable because hot_updates rejects reordering.
#[cfg(feature = "hysteria2-inbound")]
struct PeerLimits {
    defaults: hy::ServerLimits,
    overrides: Box<[Option<u16>]>,
}

#[cfg(feature = "hysteria2-inbound")]
impl PeerLimits {
    fn new(cfg: &Config) -> Self {
        Self {
            defaults: cfg.optimisation.hysteria_limits(),
            overrides: cfg
                .inbounds
                .iter()
                .map(|entry| entry.quic_peer_limit)
                .collect(),
        }
    }

    fn at(&self, index: usize) -> hy::ServerLimits {
        let mut limits = self.defaults;
        if let Some(peers) = self.overrides[index] {
            limits.peers = usize::from(peers);
        }
        limits
    }

    fn log_changes(&self, cfg: &Config, old: Option<&Self>) {
        let profile = match cfg.optimisation {
            Optimisation::Client => "client",
            Optimisation::Server => "server",
        };
        for (index, entry) in cfg.inbounds.iter().enumerate() {
            if entry.kind == InboundKind::Hysteria2
                && old.is_none_or(|before| {
                    before.defaults != self.defaults
                        || before.overrides[index] != self.overrides[index]
                })
            {
                tracing::info!(tag = ?entry.tag, profile, quic_peer_limit = self.at(index).peers, "Hysteria2 admission");
            }
        }
    }
}

pub struct Engine {
    pub(crate) shared: Arc<Shared>,
    listeners: Vec<(String, SocketAddr)>,
    #[cfg(feature = "hysteria2-inbound")]
    peer_limits: watch::Sender<PeerLimits>,
    #[cfg(all(feature = "hysteria2-inbound", target_os = "linux"))]
    intake: HashMap<String, hy::UdpIntake>,
    tun_names: Vec<(String, String)>,
    #[cfg(feature = "tun")]
    tuns: HashMap<String, std::sync::Weak<crate::tun::Control>>,
}

#[cfg(all(target_os = "linux", feature = "vless-inbound"))]
fn bind_server_vless(addr: SocketAddr) -> io::Result<TcpListener> {
    use tokio::net::TcpSocket;

    // A cold burst of 100 duplex users can queue two TCP handshakes
    // per user. Size only the accept queue, leaving admission unchanged.
    let socket = if addr.is_ipv4() {
        TcpSocket::new_v4()?
    } else {
        TcpSocket::new_v6()?
    };
    socket.set_reuseaddr(true)?;
    socket.bind(addr)?;
    socket.listen(256)
}

#[cfg(all(test, target_os = "linux", feature = "vless-inbound"))]
#[tokio::test]
async fn vless_listener_queues_one_hundred_duplex_pairs_before_accept() -> io::Result<()> {
    // The host can clamp the requested backlog. Never change host limits.
    if std::fs::read_to_string("/proc/sys/net/core/somaxconn")?
        .trim()
        .parse::<usize>()
        .unwrap_or(0)
        < 200
    {
        return Ok(());
    }
    for ip in [
        std::net::IpAddr::from([127, 0, 0, 1]),
        std::net::IpAddr::from(std::net::Ipv6Addr::LOCALHOST),
    ] {
        let local = SocketAddr::new(ip, 0);
        let listener = bind_server_vless(local)?;
        let dst = listener.local_addr()?;
        let mut clients = Vec::with_capacity(200);
        // Keep all peers alive. There is deliberately no accept during the burst.
        for n in 0..200 {
            let client = timeout(Duration::from_millis(300), TcpStream::connect(dst))
                .await
                .unwrap_or_else(|_| panic!("backlog exhausted after {n} handshakes"))?;
            clients.push(client);
        }
        for client in clients {
            let (accepted, peer) = timeout(Duration::from_secs(1), listener.accept()).await??;
            assert_eq!(peer, client.local_addr()?);
            assert_eq!(accepted.local_addr()?, dst);
        }
    }
    Ok(())
}

enum Listener {
    Tcp(TcpListener),
    #[cfg(feature = "hysteria2-inbound")]
    Hy(hy::Server),
}
impl Listener {
    async fn shutdown(self) {
        match self {
            Self::Tcp(_) => {}
            #[cfg(feature = "hysteria2-inbound")]
            Self::Hy(server) => server.shutdown().await,
        }
    }

    async fn run(self, owner: Arc<Shared>, inbound: Inbound) {
        let inbound = Arc::new(inbound);
        tokio::select! {
            biased;
            _ = owner.stop.cancelled() => {},
            error = self.dispatch(&owner, &inbound) => {
                if !owner.stop.is_cancelled() {
                    tracing::error!(tag=?inbound.tag,kind=?error.kind(),"listener stopped, restart required");
                    owner.listener_failures.send_modify(|failed| {
                        failed.push((inbound.tag.clone(), error.kind()));
                    });
                }
            }
        }
        self.shutdown().await;
    }

    async fn dispatch(&self, owner: &Arc<Shared>, inbound: &Arc<Inbound>) -> io::Error {
        loop {
            // Reserve no slots for idle listeners. Keep at most one
            // request pending per listener, even at full admission.
            let (accepted, permit, span) = match self {
                Self::Tcp(listener) => {
                    let Ok((tcp, _)) = listener.accept().await else {
                        // Transient accept failure. The outer select still
                        // observes shutdown during this backoff.
                        tokio::time::sleep(Duration::from_millis(100)).await;
                        continue;
                    };
                    let span = hy::diagnostics::span("local");
                    if tracing::enabled!(tracing::Level::DEBUG)
                        && let Ok(local) = tcp.local_addr()
                        && local.ip().is_loopback()
                    {
                        tracing::debug!(parent:&span, listener_id=local.port(),"loopback setup");
                    }
                    (
                        crate::proxy::Accepted::Tcp(tcp),
                        owner.acquire_slot().await,
                        span,
                    )
                }
                #[cfg(feature = "hysteria2-inbound")]
                Self::Hy(server) => {
                    let request = match server.accept().await {
                        Ok(req) => req,
                        Err(error) => return error,
                    };
                    let span = match &request {
                        hy::Request::Tcp(req) => req.setup_span(),
                        hy::Request::Udp(_) => tracing::Span::none(),
                    };
                    let permit = async {
                        let phase = hy::diagnostics::Phase::new("server.acquire_slot");
                        let slot = owner.acquire_slot().await;
                        phase.finish(true);
                        slot
                    }
                    .instrument(span.clone());
                    let permit = tokio::select! {
                        biased;
                        error = server.closed() => return error,
                        permit = permit => permit,
                    };
                    (crate::proxy::Accepted::Hy(request), permit, span)
                }
            };
            let stop = owner.stop.clone();
            let inbound = inbound.clone();
            owner.tasks.spawn(
                async move {
                    tokio::select! {
                        _ = stop.cancelled() => {},
                        r = crate::proxy::serve(permit, &inbound, accepted) => {
                            if let Err(e) = r {
                                tracing::debug!(kind=?e.kind(), "proxy request ended");
                            }
                        }
                    }
                }
                .instrument(span),
            );
        }
    }
}

impl Engine {
    pub async fn start(cfg: Config) -> io::Result<Self> {
        Self::start_controlled(cfg, Control::default()).await
    }

    /// Set the initial routing mode and selector overrides before admitting any traffic.
    pub async fn start_controlled(cfg: Config, control: Control) -> io::Result<Self> {
        Self::start_inner(
            cfg,
            #[cfg(feature = "tun")]
            None,
            control,
        )
        .await
    }

    #[cfg(feature = "tun")]
    /// Run with interfaces already configured by the host or a privileged helper.
    /// Each TUN tag must have exactly one handle. The provider owns OS policy and
    /// egress exceptions; configure manual routes and disabled OS DNS in this mode.
    pub async fn start_with_tun(
        cfg: Config,
        devices: HashMap<String, tun_rs::AsyncDevice>,
    ) -> io::Result<Self> {
        Self::start_with_tun_controlled(cfg, devices, Control::default()).await
    }

    #[cfg(feature = "tun")]
    pub async fn start_with_tun_controlled(
        cfg: Config,
        devices: HashMap<String, tun_rs::AsyncDevice>,
        control: Control,
    ) -> io::Result<Self> {
        let tuns: Vec<_> = cfg
            .inbounds
            .iter()
            .filter(|i| i.kind == InboundKind::Tun)
            .collect();
        if devices.len() != tuns.len() || tuns.iter().any(|i| !devices.contains_key(&i.tag)) {
            return Err(invalid(
                "provided TUN handles must match the configured inbound tags",
            ));
        }
        if tuns
            .iter()
            .any(|i| i.auto_route || i.dns_mode != crate::options::TunDns::Disabled)
        {
            return Err(invalid(
                "the external TUN owner manages routes and interface DNS",
            ));
        }
        Self::start_inner(cfg, Some(devices), control).await
    }
    async fn start_inner(
        cfg: Config,
        #[cfg(feature = "tun")] mut devices: Option<HashMap<String, tun_rs::AsyncDevice>>,
        control: Control,
    ) -> io::Result<Self> {
        #[cfg(feature = "hysteria2-inbound")]
        let mut cfg = cfg;
        validate_choices(&cfg, &control.selectors)?;
        let mode = control.mode.unwrap_or_default();
        let choices = Arc::new(control.selectors);
        #[cfg(feature = "tun")]
        let mut tun_controls = HashMap::new();
        let egress = if cfg.route.auto_detect_interface {
            crate::platform::Egress::detected()
        } else {
            crate::platform::Egress::default()
        };
        #[cfg(feature = "tun")]
        let mut egress = egress;
        #[cfg(not(feature = "tun"))]
        let tun_names = Vec::new();
        let mut listeners = vec![];
        #[cfg(feature = "hysteria2-inbound")]
        let (peer_limits, limit) = watch::channel(PeerLimits::new(&cfg));
        #[cfg(all(feature = "hysteria2-inbound", target_os = "linux"))]
        let socket_profile = cfg.optimisation;
        #[cfg(all(feature = "hysteria2-inbound", target_os = "linux"))]
        let socket_plan = |entry: &Inbound| {
            entry.socket_plan(
                socket_profile,
                tokio::runtime::Handle::current().metrics().num_workers(),
            )
        };
        #[cfg(all(feature = "hysteria2-inbound", target_os = "linux"))]
        let udp_receiver = if cfg
            .inbounds
            .iter()
            .any(|i| socket_plan(i).is_some_and(|(_, dedicated)| dedicated))
        {
            match hy::UdpReceiver::new() {
                Ok(receiver) => Some(Arc::new(receiver)),
                Err(error) if cfg.inbounds.iter().all(|i| !i.requires_receiver()) => {
                    tracing::warn!(%error, "Hysteria2 UDP receiver unavailable, using main runtime");
                    None
                }
                Err(error) => return Err(error),
            }
        } else {
            None
        };
        #[cfg(all(feature = "hysteria2-inbound", target_os = "linux"))]
        let mut intake = HashMap::new();
        let mut bound = vec![];
        #[cfg(feature = "tun")]
        let mut tuns = vec![];
        #[cfg(feature = "tun")]
        let mut tun_names = vec![];
        let tasks = TaskTracker::new();
        let prepared = async {
            let entries = cfg.inbounds.iter();
            // Listener admission limits are indexed in declaration order, including TUNs.
            #[cfg(feature = "hysteria2-inbound")]
            let entries = entries.enumerate();
            for entry in entries {
                #[cfg(feature = "hysteria2-inbound")]
                let (index, entry) = entry;
                #[cfg(feature = "tun")]
                if entry.kind == InboundKind::Tun {
                    let tun = crate::tun::Prepared::open(
                        entry,
                        cfg.optimisation,
                        devices.as_mut().and_then(|d| d.remove(&entry.tag)),
                    )
                    .await?;
                    if entry.auto_route || entry.dns_mode != crate::options::TunDns::Disabled {
                        egress = crate::platform::Egress::tun(tun.index()?);
                    }
                    tun_names.push((entry.tag.clone(), tun.name()?));
                    tun_controls.insert(entry.tag.clone(), Arc::downgrade(tun.control()));
                    tuns.push((entry.tag.clone(), tun));
                    continue;
                }
                let (socket, addr) = match entry.kind {
                    #[cfg(feature = "hysteria2-inbound")]
                    InboundKind::Hysteria2 => {
                        let server =
                            match cfg.hy_servers.remove(&entry.tag).and_then(Arc::into_inner) {
                                Some(server) => server,
                                None => entry
                                    .hy_server(&format!("$/inbounds/{index}"))
                                    .map_err(io::Error::other)?,
                            };
                        #[cfg(target_os = "linux")]
                        let server = {
                            let (count, dedicated) = socket_plan(entry)
                                .ok_or_else(|| invalid("missing Hysteria2 binding"))?;
                            let server = server
                                .with_udp_sockets(count)?
                                .with_parallel_intake(entry.parallel_requested());
                            match &udp_receiver {
                                Some(rx) if dedicated => server.with_udp_receiver(rx.clone()),
                                _ => server,
                            }
                        };
                        let current = limit.clone();
                        let s = hy::Server::bind_with_limits(entry.addr(), server, move || {
                            current.borrow().at(index)
                        })?;
                        let addr = match s.local_addr() {
                            Ok(addr) => addr,
                            Err(e) => {
                                s.shutdown().await;
                                return Err(e);
                            }
                        };
                        #[cfg(target_os = "linux")]
                        intake.insert(entry.tag.clone(), s.udp_intake().clone());
                        (Listener::Hy(s), addr)
                    }
                    #[cfg(all(target_os = "linux", feature = "vless-inbound"))]
                    crate::config::InboundKind::Vless
                        if matches!(cfg.optimisation, Optimisation::Server) =>
                    {
                        let s = bind_server_vless(entry.addr())?;
                        let addr = s.local_addr()?;
                        (Listener::Tcp(s), addr)
                    }
                    _ => {
                        let s = TcpListener::bind(entry.addr()).await?;
                        let addr = s.local_addr()?;
                        (Listener::Tcp(s), addr)
                    }
                };
                bound.push((entry.clone(), socket));
                listeners.push((entry.tag.clone(), addr));
            }
            let snapshot = Arc::new(Snapshot::new(cfg, egress, tasks.clone())?);
            let initial_sets = snapshot
                .prepare_sets(choices.clone(), mode.as_str(), 0)
                .await?;
            snapshot.sets.publish(initial_sets)?;
            Ok::<_, io::Error>(snapshot)
        }
        .await;
        let snapshot = match prepared {
            Ok(snapshot) => snapshot,
            Err(error) => {
                for (_, listener) in bound {
                    listener.shutdown().await;
                }
                return Err(error);
            }
        };
        #[cfg(feature = "hysteria2-inbound")]
        limit.borrow().log_changes(&snapshot.cfg, None);
        let (shared, probes) = Shared::active(snapshot.clone(), tasks, mode, choices);
        for (inbound, socket) in bound {
            shared.tasks.spawn(socket.run(shared.clone(), inbound));
        }
        #[cfg(feature = "tun")]
        for (tag, tun) in tuns {
            let owner = shared.clone();
            shared.tasks.spawn(async move {
                owner.supervise_tun(tun.run(&owner, &tag)).await;
            });
        }
        shared.start_probes(&snapshot, &probes);
        Ok(Self {
            shared,
            listeners,
            #[cfg(feature = "hysteria2-inbound")]
            peer_limits,
            #[cfg(all(feature = "hysteria2-inbound", target_os = "linux"))]
            intake,
            tun_names,
            #[cfg(feature = "tun")]
            tuns: tun_controls,
        })
    }
    pub async fn lookup(
        &self,
        name: &str,
        server: Option<&str>,
    ) -> io::Result<Vec<std::net::IpAddr>> {
        let context = self.shared.context();
        tokio::select! {_=self.shared.stop.cancelled()=>Err(io::Error::other("engine stopped")),r=timeout(DEADLINE,context.lookup(name,server))=>r?}
    }
    /// Resolve A records at the requested server, independently of the default family strategy.
    pub async fn lookup_ipv4(
        &self,
        name: &str,
        server: Option<&str>,
    ) -> io::Result<Vec<std::net::Ipv4Addr>> {
        let context = self.shared.context();
        let addresses = tokio::select! {
            _ = self.shared.stop.cancelled() => return Err(io::Error::other("engine stopped")),
            r = timeout(DEADLINE, context.lookup_with_strategy(name, server, crate::options::Strategy::Ipv4Only)) => r??,
        };
        Ok(addresses
            .into_iter()
            .filter_map(|ip| match ip {
                std::net::IpAddr::V4(v4) => Some(v4),
                std::net::IpAddr::V6(_) => None,
            })
            .collect())
    }

    /// Actual Linux receive mode and live reader count for a bound HY2 listener.
    #[cfg(all(feature = "hysteria2-inbound", target_os = "linux"))]
    pub fn hysteria2_intake(&self, tag: &str) -> Option<&hy::UdpIntake> {
        self.intake.get(tag)
    }

    pub fn tun_interfaces(&self) -> &[(String, String)] {
        &self.tun_names
    }
    pub async fn wait_stopped(&self) {
        self.shared.stop.cancelled().await;
    }
    pub fn listeners(&self) -> &[(String, SocketAddr)] {
        &self.listeners
    }
    /// Terminal inbound failures since startup, one entry per failed listener.
    /// A failed HY2 listener needs a restart. Other listeners keep serving.
    pub fn subscribe_listener_failures(&self) -> watch::Receiver<Vec<(String, io::ErrorKind)>> {
        self.shared.listener_failures.subscribe()
    }

    pub fn subscribe(&self) -> watch::Receiver<Status> {
        self.shared.state.subscribe()
    }
    pub fn probe_delays(&self, group: &str) -> Option<HashMap<String, Duration>> {
        self.shared
            .live
            .lock()
            .unwrap()
            .snapshot
            .groups
            .get(group)
            .map(|g| g.history())
    }
    pub fn status(&self) -> Status {
        *self.shared.state.borrow()
    }
    pub fn connections(&self) -> Vec<ConnectionInfo> {
        self.shared
            .live
            .lock()
            .unwrap()
            .connections
            .values()
            .map(|a| {
                let mut i = a.info.clone();
                (i.sent_bytes, i.received_bytes) = a.bytes.bytes();
                i
            })
            .collect()
    }
    pub fn close(&self, id: u64) -> bool {
        self.shared
            .live
            .lock()
            .unwrap()
            .connections
            .get(&id)
            .is_some_and(|a| {
                a.cancel.cancel();
                true
            })
    }
    pub fn close_all(&self) {
        for a in self.shared.live.lock().unwrap().connections.values() {
            a.cancel.cancel();
        }
    }
    pub fn transferred_bytes(&self) -> (u64, u64) {
        let t = self.route_traffic();
        (
            t.direct_upload.wrapping_add(t.proxy_upload),
            t.direct_download.wrapping_add(t.proxy_download),
        )
    }

    /// Cumulative payload bytes through final Direct and proxy outbounds, including closed flows.
    pub fn route_traffic(&self) -> RouteTraffic {
        let (direct_upload, direct_download) = self.shared.direct.bytes();
        let (proxy_upload, proxy_download) = self.shared.proxied.bytes();
        RouteTraffic {
            direct_upload,
            direct_download,
            proxy_upload,
            proxy_download,
        }
    }

    pub fn groups(&self) -> Vec<GroupStatus> {
        let l = self.shared.live.lock().unwrap();
        l.snapshot
            .cfg
            .outbounds
            .iter()
            .filter_map(|out| {
                let (kind, selected_tcp, selected_udp, delays) = match out.kind {
                    OutboundKind::Selector => {
                        let member = selected(out, &l.choices).to_owned();
                        (
                            "selector",
                            Some(member.clone()),
                            Some(member),
                            HashMap::new(),
                        )
                    }
                    OutboundKind::UrlTest => {
                        let group = &l.snapshot.groups[&out.tag];
                        let (tcp, udp, delays) = group.observation(&l.snapshot, out);
                        ("urltest", tcp, udp, delays)
                    }
                    _ => return None,
                };
                Some(GroupStatus {
                    tag: out.tag.clone(),
                    kind,
                    members: out.outbounds.clone(),
                    selected: selected_tcp,
                    selected_udp,
                    delays,
                })
            })
            .collect()
    }

    pub fn set_mode(&self, mode: Mode) {
        let _ = self.control(Control {
            mode: Some(mode),
            ..Default::default()
        });
    }

    pub fn select(&self, tag: &str, member: &str) -> io::Result<()> {
        self.control(Control {
            selectors: [(tag.to_owned(), member.to_owned())].into(),
            ..Default::default()
        })
    }

    /// Change routing mode and selection together, optionally closing previously admitted flows.
    pub fn control(&self, control: Control) -> io::Result<()> {
        let mut l = self.shared.live.lock().unwrap();
        if self.shared.stop.is_cancelled() {
            return Err(io::Error::other("engine stopped"));
        }
        let snapshot = l.snapshot.clone();
        let cfg = &snapshot.cfg;
        validate_choices(cfg, &control.selectors)?;
        let mut choices = l.choices.clone();
        if control
            .selectors
            .iter()
            .any(|(tag, member)| choices.get(tag) != Some(member))
        {
            Arc::make_mut(&mut choices).extend(control.selectors);
        }
        let mode = control.mode.unwrap_or(l.mode);
        if mode != l.mode || !Arc::ptr_eq(&choices, &l.choices) {
            l.advance_network();
        }
        l.change_controls(cfg, choices, mode, control.close_connections, false);
        self.shared.state.send_replace(l.status());
        Ok(())
    }

    fn hot_updates(&self, old: &Config, new: &Config) -> Option<ListenerUpdates> {
        #[cfg(all(feature = "tun", target_os = "linux"))]
        if old.optimisation != new.optimisation
            && old.inbounds.iter().any(|i| {
                i.kind == InboundKind::Tun
                    && self
                        .tuns
                        .get(&i.tag)
                        .and_then(std::sync::Weak::upgrade)
                        .is_some_and(|tun| !tun.is_external())
            })
        {
            // Virtio framing is negotiated when we open the TUN descriptor.
            return None;
        }
        #[cfg(all(feature = "tun", windows))]
        if old.optimisation != new.optimisation
            && self
                .tuns
                .values()
                .filter_map(std::sync::Weak::upgrade)
                .any(|tun| !tun.is_external())
        {
            // Wintun's ring capacity is fixed when the session is created.
            return None;
        }
        if new.dns.as_ref().and_then(|d| d.fake_identity())
            != old.dns.as_ref().and_then(|d| d.fake_identity())
            || new.route.auto_detect_interface != old.route.auto_detect_interface
            || new.inbounds.len() != old.inbounds.len()
        {
            return None;
        }
        #[cfg(not(feature = "tun"))]
        return old
            .inbounds
            .iter()
            .zip(&new.inbounds)
            .all(|(a, b)| a.same_binding(b))
            .then_some(());
        #[cfg(feature = "tun")]
        {
            let mut updates = Vec::new();
            for (i, (before, after)) in old.inbounds.iter().zip(&new.inbounds).enumerate() {
                if before.same_binding(after) {
                    continue;
                }
                let tun = self.tuns.get(&before.tag)?.upgrade()?;
                if !tun.can_update(before, after) {
                    return None;
                }
                updates.push(i);
            }
            Some(updates)
        }
    }
    /// Atomically replace routing and outbound resources. A different listener needs a new engine.
    pub async fn apply(&self, cfg: Config) -> io::Result<Apply> {
        self.apply_revision(cfg, None).await
    }
    pub async fn apply_revision(&self, cfg: Config, expected: Option<u64>) -> io::Result<Apply> {
        self.apply_controlled(cfg, expected, Control::default())
            .await
    }

    pub async fn apply_controlled(
        &self,
        cfg: Config,
        expected: Option<u64>,
        control: Control,
    ) -> io::Result<Apply> {
        validate_choices(&cfg, &control.selectors)?;
        let (base, changed, staged_choices, staged_mode, staged_updates) = {
            let live = self.shared.live.lock().unwrap();
            let old = &live.snapshot.cfg;
            if self.shared.stop.is_cancelled() {
                return Err(io::Error::other("engine stopped"));
            }
            if expected.is_some_and(|r| r != live.revision) {
                return Err(io::Error::other("stale revision"));
            }
            let Some(updates) = self.hot_updates(old, &cfg) else {
                return Ok(Apply::RestartRequired);
            };
            (
                live.context(),
                live.network_changed.clone(),
                effective_choices(&cfg, &live.choices, &control.selectors),
                control.mode.unwrap_or(live.mode),
                updates,
            )
        };
        let next = Arc::new(Snapshot::new(
            cfg,
            base.snapshot.egress,
            self.shared.tasks.clone(),
        )?);
        let staged_dns = next.refresh_stop.clone().drop_guard();
        let inherited = next.sets.inherit(&base.snapshot, &next.cfg.route.rule_set);
        let stale =
            || io::Error::other("stale revision or network context during rule-set preparation");
        let pending = if next.sets.missing(&next.cfg.route.rule_set) {
            tokio::select! {biased;_=self.shared.stop.cancelled()=>return Err(io::Error::other("engine stopped")),_=changed.cancelled()=>return Err(stale()),r=next.prepare_sets(staged_choices.clone(),staged_mode.as_str(),base.epoch)=>r?}
        } else {
            Vec::new()
        };
        let mut l = self.shared.live.lock().unwrap();
        if self.shared.stop.is_cancelled() {
            return Err(io::Error::other("engine stopped"));
        }
        if expected.is_some_and(|r| r != l.revision) {
            return Err(io::Error::other("stale revision"));
        }
        if !pending.is_empty() && changed.is_cancelled() {
            return Err(stale());
        }
        // A refresh publishes under this same lock, without changing the
        // engine revision. Keep a newer copy of any unchanged remote set.
        if !l.snapshot.sets.unchanged_since(&inherited) {
            next.sets.inherit(&l.snapshot, &next.cfg.route.rule_set);
        }
        let planned = if Arc::ptr_eq(&l.snapshot, &base.snapshot) {
            Some(staged_updates)
        } else {
            self.hot_updates(&l.snapshot.cfg, &next.cfg)
        };
        let Some(planned) = planned else {
            return Ok(Apply::RestartRequired);
        };
        #[cfg(not(feature = "tun"))]
        let () = planned;
        #[cfg(feature = "tun")]
        let current = l.snapshot.clone();
        #[cfg(feature = "tun")]
        let updates = planned
            .into_iter()
            .map(|index| {
                let before = &current.cfg.inbounds[index];
                let after = &next.cfg.inbounds[index];
                let tun = self
                    .tuns
                    .get(&before.tag)
                    .and_then(std::sync::Weak::upgrade)
                    .ok_or_else(|| io::Error::other("TUN unavailable during reload"))?;
                Ok(TunUpdate { tun, before, after })
            })
            .collect::<io::Result<Vec<_>>>()?;
        #[cfg(feature = "tun")]
        self.shared.publish_with_tuns(
            &mut l,
            &updates,
            |u| u.tun.update(u.before, u.after),
            |u| u.tun.update(u.after, u.before),
            || next.sets.publish(pending),
        )?;
        #[cfg(not(feature = "tun"))]
        next.sets.publish(pending)?;
        let choices = if changed.is_cancelled() {
            effective_choices(&next.cfg, &l.choices, &control.selectors)
        } else {
            staged_choices
        };
        let mode = control.mode.unwrap_or(l.mode);
        l.change_controls(&next.cfg, choices, mode, control.close_connections, true);
        l.probes.cancel();
        l.probes = CancellationToken::new();
        let probes = l.probes.clone();
        l.snapshot.refresh_stop.cancel();
        l.advance_network();
        staged_dns.disarm();
        #[cfg(feature = "hysteria2-inbound")]
        {
            let limits = PeerLimits::new(&next.cfg);
            limits.log_changes(&next.cfg, Some(&self.peer_limits.borrow()));
            self.peer_limits.send_replace(limits);
        }
        let grew = next.cfg.optimisation.connection_slots()
            > l.snapshot.cfg.optimisation.connection_slots();
        l.snapshot = next.clone();
        l.revision += 1;
        let revision = l.revision;
        self.shared.state.send_replace(l.status());
        drop(l);
        if grew {
            self.shared.slot_available.notify_waiters();
        }
        self.shared.start_probes(&next, &probes);
        Ok(Apply::Applied(revision))
    }
    /// Time until a TCP stream through this exact outbound can exchange caller-supplied bytes.
    pub async fn probe(
        &self,
        tag: &str,
        host: &str,
        port: u16,
        request: &[u8],
        expected: &[u8],
    ) -> io::Result<Duration> {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        if expected.is_empty() || expected.len() > 65536 || request.len() > 65536 {
            return Err(invalid("invalid probe size"));
        }
        let dst = Target::new(host, port)?;
        let flow = self.shared.flow("probe", &dst, "tcp", Some(tag)).await?;
        let start = std::time::Instant::now();
        tokio::select! {_=flow.cancel.cancelled()=>Err(io::Error::other("probe cancelled")),r=timeout(DEADLINE,async {
            let mut s=flow.dial_tcp(false, |_| Ok(())).await?;s.write_all(request).await?;
            let mut read=vec![0;expected.len()];s.read_exact(&mut read).await?;
            if read!=expected{return Err(invalid("unexpected probe response"));} Ok(start.elapsed())
        })=>r?}
    }
    pub async fn shutdown(&self) {
        self.shared.request_stop();
        self.shared.tasks.close();
        self.shared.tasks.wait().await;
        self.shared.udp_queue_drops.report();
    }
}
impl Drop for Engine {
    fn drop(&mut self) {
        self.shared.request_stop();
    }
}

#[cfg(all(test, feature = "tun", feature = "process", feature = "fakeip"))]
mod profile_tests;

#[cfg(test)]
mod admission_tests;

#[cfg(test)]
mod stop_tests;

#[tokio::test]
async fn reloading_profile_wakes_waiters_and_counts_existing_slots() {
    let engine = Engine::start(Config::builder().build().unwrap())
        .await
        .unwrap();
    let mut slots: Vec<_> = (0..256)
        .map(|_| engine.shared.try_slot().unwrap())
        .collect();
    assert!(engine.shared.try_slot().is_none());
    let pending = engine.shared.acquire_slot();
    tokio::pin!(pending);
    assert!(futures_util::poll!(&mut pending).is_pending());
    engine
        .apply(
            Config::builder()
                .optimisation(Optimisation::Server)
                .build()
                .unwrap(),
        )
        .await
        .unwrap();
    let extra = timeout(Duration::from_secs(1), pending).await.unwrap();
    #[cfg(feature = "hysteria2-inbound")]
    assert_eq!(
        engine.peer_limits.borrow().defaults,
        hy::ServerLimits {
            peers: 1024,
            udp_burst: true
        }
    );
    engine
        .apply(Config::builder().build().unwrap())
        .await
        .unwrap();
    #[cfg(feature = "hysteria2-inbound")]
    assert_eq!(
        engine.peer_limits.borrow().defaults,
        hy::ServerLimits {
            peers: 32,
            udp_burst: false
        }
    );
    assert!(engine.shared.try_slot().is_none());
    drop(extra);
    assert!(engine.shared.try_slot().is_none());
    slots.pop();
    assert!(engine.shared.try_slot().is_some());
    drop(slots);
    engine.shutdown().await;
}
