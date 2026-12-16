//! HTTP(S) HEAD probes use a specific leaf outbound and optional DNS transport.
use crate::{
    config::{ConfigError, Outbound},
    engine::{DEADLINE, Snapshot, Stream},
    resolve::{Context, dial_proxy_resolved},
    wire::{Target, invalid},
};
use futures_util::{StreamExt, stream};
use http_body_util::Empty;
use hyper::{Request, Uri, body::Bytes, header::HOST};
use hyper_util::rt::TokioIo;
use std::{
    collections::HashMap,
    io,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};
use tokio::{sync::Notify, time::timeout};
use tokio_rustls::{
    TlsConnector,
    rustls::{self, RootCertStore, pki_types::ServerName},
};

#[derive(Clone, serde::Deserialize)]
pub(crate) struct ProbeResolver {
    pub server: String,
    #[serde(default)]
    pub strategy: String,
}
struct Results {
    latest: HashMap<String, Duration>,
    tcp: Option<String>,
    udp: Option<String>,
    used: Option<Instant>,
}
pub(crate) struct Group {
    url: Uri,
    target: Target,
    interval: Duration,
    idle: Duration,
    tolerance: Duration,
    state: Mutex<Results>,
    wake: Notify,
}
pub(crate) fn duration(text: &str, default: Duration) -> Option<Duration> {
    if text.is_empty() || text == "0s" {
        return Some(default);
    }
    let (val, unit) = text.split_at(text.find(|ch: char| !ch.is_ascii_digit())?);
    let value: u64 = val.parse().ok()?;
    let ms = value.checked_mul(match unit {
        "ms" => 1,
        "s" => 1000,
        "m" => 60_000,
        "h" => 3_600_000,
        "d" => 86_400_000,
        _ => return None,
    })?;
    if ms == 0 {
        return Some(default);
    }
    (ms <= 31_536_000_000).then(|| Duration::from_millis(ms))
}
impl Group {
    pub fn new(out: &Outbound, path: &str) -> Result<Self, ConfigError> {
        let err = |field: &str| ConfigError {
            path: format!("{path}/{field}"),
            message: "invalid URL test option",
        };
        let url: Uri = if out.url.is_empty() {
            "https://www.gstatic.com/generate_204"
        } else {
            &out.url
        }
        .parse()
        .map_err(|_| err("url"))?;
        let target = Target::from_http_uri(&url).map_err(|_| err("url"))?;
        let interval =
            duration(&out.interval, Duration::from_secs(180)).ok_or_else(|| err("interval"))?;
        let idle = duration(&out.idle_timeout, Duration::from_secs(1800))
            .ok_or_else(|| err("idle_timeout"))?;
        if interval > idle {
            return Err(err("idle_timeout"));
        }
        let tolerance = Duration::from_millis(if out.tolerance == 0 {
            50
        } else {
            out.tolerance.into()
        });
        Ok(Self {
            url,
            target,
            interval,
            idle,
            tolerance,
            state: Mutex::new(Results {
                latest: HashMap::new(),
                tcp: None,
                udp: None,
                used: None,
            }),
            wake: Notify::new(),
        })
    }
    pub fn choice(&self, snap: &Snapshot, out: &Outbound, network: &str) -> io::Result<String> {
        let mut state = self.state.lock().unwrap();
        state.used = Some(Instant::now());
        self.wake.notify_one();
        let choice = if network == "udp" {
            &state.udp
        } else {
            &state.tcp
        };
        choice
            .clone()
            .or_else(|| {
                out.outbounds
                    .iter()
                    .find(|tag| eligible(snap, tag, network))
                    .cloned()
            })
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
        tokio::time::sleep(self.interval).await;
        loop {
            let recent = self
                .state
                .lock()
                .unwrap()
                .used
                .is_some_and(|t| t.elapsed() < self.idle);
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
                let result = timeout(
                    DEADLINE,
                    self.probe(
                        ctx,
                        &ctx.snapshot.cfg.outbounds[ctx.snapshot.cfg.indices[name]],
                        out.probe_domain_resolvers.get(name),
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
                    && best.is_none_or(|(_, d)| d > delay + self.tolerance)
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
    ) -> io::Result<Duration> {
        let auth = self
            .url
            .authority()
            .ok_or_else(|| invalid("missing probe host"))?;
        let https = self.url.scheme_str() == Some("https");
        let host = self.target.host.as_str();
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
                    (!probe.strategy.is_empty()).then_some(&probe.strategy),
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
        let mut carrier: Stream = if out.kind == "direct" {
            let ips = match resolved {
                Some(ips) => ips,
                None => ctx.direct_ips(Some(out), host).await?,
            };
            let targets: Vec<_> = ips
                .into_iter()
                .map(|ip| std::net::SocketAddr::new(ip, self.target.port))
                .collect();
            Box::new(ctx.snapshot.egress.tcp(&targets, out.tcp_options).await?)
        } else {
            dial_proxy_resolved(
                ctx,
                out,
                &self.target,
                resolved.as_deref().unwrap_or_default(),
                false,
            )
            .await?
        };
        if https {
            let roots = RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
            let provider = rustls::crypto::aws_lc_rs::default_provider();
            let tls = rustls::ClientConfig::builder_with_provider(Arc::new(provider))
                .with_safe_default_protocol_versions()
                .map_err(io::Error::other)?
                .with_root_certificates(roots)
                .with_no_client_auth();
            let name =
                ServerName::try_from(host.to_owned()).map_err(|_| invalid("invalid HTTPS host"))?;
            carrier = Box::new(
                TlsConnector::from(Arc::new(tls))
                    .connect(name, carrier)
                    .await?,
            );
        }
        let (mut client, driver) = hyper::client::conn::http1::handshake(TokioIo::new(carrier))
            .await
            .map_err(io::Error::other)?;
        let req = Request::head(self.url.path_and_query().map_or("/", |v| v.as_str()))
            .header(HOST, auth.as_str())
            .body(Empty::<Bytes>::new())
            .map_err(io::Error::other)?;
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
    out.network.is_empty() || out.network == network
}
