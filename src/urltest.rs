//! HTTP(S) HEAD probes use a specific leaf outbound and optional DNS transport.
use crate::config::OutboundKind;
use crate::options::{Resolver as ProbeResolver, UrlTest};
use crate::{
    config::{ConfigError, Outbound},
    engine::{DEADLINE, Snapshot, Stream},
    http::Endpoint,
    resolve::{Context, dial_proxy_resolved},
    wire::invalid,
};
use futures_util::{StreamExt, stream};
use hyper::Method;
use hyper_util::rt::TokioIo;
use std::{
    collections::HashMap,
    io,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};
use tokio::{sync::Notify, time::timeout_at};
struct Results {
    latest: HashMap<String, Duration>,
    tcp: Option<String>,
    udp: Option<String>,
    used: Option<Instant>,
}
pub(crate) struct Settings {
    endpoint: Endpoint,
    interval: Duration,
    idle: Duration,
    tolerance: Duration,
}
pub(crate) struct Group {
    settings: Arc<Settings>,
    state: Mutex<Results>,
    wake: Notify,
}
impl Settings {
    pub fn new(out: &UrlTest, path: &str) -> Result<Self, ConfigError> {
        let err = |field: &str| ConfigError {
            path: format!("{path}/{field}"),
            message: "invalid URL test option",
        };
        let url = if out.url.is_empty() {
            "https://www.gstatic.com/generate_204"
        } else {
            &out.url
        };
        let endpoint = Endpoint::new(url).map_err(|_| err("url"))?;
        let interval = if out.interval.is_zero() {
            Duration::from_secs(180)
        } else {
            out.interval
        };
        let idle = if out.idle_timeout.is_zero() {
            Duration::from_secs(1800)
        } else {
            out.idle_timeout
        };
        if interval > idle || idle > Duration::from_secs(31_536_000) {
            return Err(err("idle_timeout"));
        }
        let tolerance = if out.tolerance.is_zero() {
            Duration::from_millis(50)
        } else {
            out.tolerance
        };
        if tolerance > Duration::from_millis(u16::MAX.into()) {
            return Err(err("tolerance"));
        }
        Ok(Self {
            endpoint,
            interval,
            idle,
            tolerance,
        })
    }
}
impl Group {
    pub fn new(settings: Arc<Settings>) -> Self {
        Self {
            settings,
            state: Mutex::new(Results {
                latest: HashMap::new(),
                tcp: None,
                udp: None,
                used: None,
            }),
            wake: Notify::new(),
        }
    }
    pub fn choice(&self, snap: &Snapshot, out: &Outbound, network: &str) -> io::Result<usize> {
        let mut state = self.state.lock().unwrap();
        state.used = Some(Instant::now());
        self.wake.notify_one();
        let choice = if network == "udp" {
            &state.udp
        } else {
            &state.tcp
        };
        choice
            .as_ref()
            .or_else(|| {
                out.outbounds
                    .iter()
                    .find(|tag| eligible(snap, tag, network))
            })
            .map(|member| snap.cfg.indices[member])
            .ok_or_else(|| invalid("no compatible URL test member"))
    }
    pub fn observation(
        &self,
        snap: &Snapshot,
        out: &Outbound,
    ) -> (Option<String>, Option<String>, HashMap<String, Duration>) {
        let state = self.state.lock().unwrap();
        let fallback = |network| {
            out.outbounds
                .iter()
                .find(|tag| eligible(snap, tag, network))
                .cloned()
        };
        (
            state.tcp.clone().or_else(|| fallback("tcp")),
            state.udp.clone().or_else(|| fallback("udp")),
            state.latest.clone(),
        )
    }

    pub fn history(&self) -> HashMap<String, Duration> {
        self.state.lock().unwrap().latest.clone()
    }
    pub async fn wait_next(&self) {
        tokio::time::sleep(self.settings.interval).await;
        loop {
            let recent = self
                .state
                .lock()
                .unwrap()
                .used
                .is_some_and(|t| t.elapsed() < self.settings.idle);
            if recent {
                return;
            }
            self.wake.notified().await;
        }
    }
    pub async fn measure(&self, ctx: &Context, out: &Outbound) -> HashMap<String, Duration> {
        stream::iter(0..out.outbounds.len())
            .map(|index| async move {
                let name = &out.outbounds[index];
                let deadline = tokio::time::Instant::now() + DEADLINE;
                let result = timeout_at(
                    deadline,
                    self.probe(
                        ctx,
                        &ctx.snapshot.cfg.outbounds[ctx.snapshot.cfg.indices[name]],
                        out.probe_domain_resolvers.get(name),
                        deadline,
                    ),
                )
                .await;
                result
                    .ok()
                    .and_then(Result::ok)
                    .map(|duration| (name.clone(), duration))
            })
            .buffer_unordered(match ctx.snapshot.cfg.optimisation {
                crate::config::Optimisation::Client => 8,
                crate::config::Optimisation::Server => 16,
            })
            .filter_map(std::future::ready)
            .collect()
            .await
    }
    /// True for each network whose effective outbound changed.
    pub fn update(
        &self,
        snap: &Snapshot,
        out: &Outbound,
        data: HashMap<String, Duration>,
    ) -> (bool, bool) {
        let mut state = self.state.lock().unwrap();
        let pick = |network: &str, previous: &Option<String>| {
            let default = out.outbounds.iter().find(|t| eligible(snap, t, network));
            let old = previous.as_ref().or(default);
            let mut best = old.and_then(|t| data.get(t).map(|d| (t, *d)));
            for t in out.outbounds.iter().filter(|t| eligible(snap, t, network)) {
                if let Some(&delay) = data.get(t)
                    && best.is_none_or(|(_, d)| d > delay + self.settings.tolerance)
                {
                    best = Some((t, delay));
                }
            }
            let new = best.map(|(t, _)| t).or(default);
            (new.cloned(), new != old)
        };
        let (tcp, tcp_changed) = pick("tcp", &state.tcp);
        let (udp, udp_changed) = pick("udp", &state.udp);
        state.latest = data;
        state.tcp = tcp;
        state.udp = udp;
        (tcp_changed, udp_changed)
    }
    async fn probe(
        &self,
        ctx: &Context,
        out: &Outbound,
        resolver: Option<&ProbeResolver>,
        deadline: tokio::time::Instant,
    ) -> io::Result<Duration> {
        let endpoint = &self.settings.endpoint;
        let host = endpoint.target.host.as_str();
        let start = Instant::now();
        let resolved = if let Some(probe) = resolver {
            let dns = ctx
                .snapshot
                .resolver
                .as_ref()
                .ok_or_else(|| invalid("missing DNS resolver"))?;
            let ips = dns
                .lookup_with_strategy(
                    host,
                    Some(&probe.server),
                    ctx.mode,
                    ctx.epoch,
                    probe.strategy,
                    ctx,
                )
                .await?;
            if ips.is_empty() {
                return Err(invalid("empty probe DNS response"));
            }
            Some(ips)
        } else {
            None
        };
        let carrier: Stream = if out.kind == OutboundKind::Direct {
            let ips = match resolved {
                Some(ips) => ips,
                None => ctx.direct_ips(Some(out), host).await?,
            };
            let targets = ips
                .into_iter()
                .map(|ip| std::net::SocketAddr::new(ip, endpoint.target.port));
            Box::new(ctx.snapshot.egress.tcp(targets, out.tcp_options).await?)
        } else {
            dial_proxy_resolved(
                ctx,
                out,
                &endpoint.target,
                resolved.as_deref().unwrap_or_default(),
                false,
                deadline,
            )
            .await?
        };
        let carrier = endpoint.wrap(carrier).await?;
        let (mut client, driver) = hyper::client::conn::http1::handshake(TokioIo::new(carrier))
            .await
            .map_err(io::Error::other)?;
        let req = endpoint.request(Method::HEAD);
        let response = client.send_request(req);
        tokio::pin!(response);
        let received = tokio::select! {
            result=&mut response=>result,
            _=driver=>response.await
        };
        received.map_err(io::Error::other)?;
        Ok(start.elapsed())
    }
}
fn eligible(snap: &Snapshot, tag: &str, network: &str) -> bool {
    let out = &snap.cfg.outbounds[snap.cfg.indices[tag]];
    out.supports(network)
}
