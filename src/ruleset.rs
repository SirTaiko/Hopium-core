//! Configured local SRS and downloaded SRS. Each update is parsed before the
//! previous snapshot can be replaced. The user's initial file remains read-only.
mod srs;
use crate::{
    config::ConfigError,
    engine::Stream,
    resolve::Context,
    wire::{Target, invalid},
};
use http_body_util::{BodyExt, Empty, Limited};
use hyper::{Request, Uri, body::Bytes, header::HOST};
use hyper_util::rt::TokioIo;
use serde::Deserialize;
use srs::{GeoSet, MAX_FILE};
use std::{
    collections::HashMap,
    io,
    net::IpAddr,
    path::{Path, PathBuf},
    sync::{Arc, RwLock},
    time::{Duration, SystemTime},
};
use tokio_rustls::{
    TlsConnector,
    rustls::{self, RootCertStore, pki_types::ServerName},
};
use tokio_util::task::AbortOnDropHandle;

#[derive(Clone, Deserialize, Default)]
#[serde(default)]
pub(crate) struct Spec {
    #[serde(rename = "type")]
    kind: String,
    pub tag: String,
    path: Option<PathBuf>,
    initial_path: Option<PathBuf>,
    url: String,
    update_interval: String,
    http_client: HttpClient,
    #[serde(skip)]
    seed: Option<Arc<GeoSet>>,
    #[serde(skip)]
    cache: Option<PathBuf>,
    #[serde(skip)]
    interval: Duration,
}
#[derive(Clone, Deserialize, Default)]
#[serde(default)]
struct HttpClient {
    detour: String,
}
impl Spec {
    pub(crate) fn validate(
        &mut self,
        base: &Path,
        cache: Option<&Path>,
        outbounds: &HashMap<String, usize>,
        p: &str,
    ) -> Result<(), ConfigError> {
        let error = |field: &str, message| ConfigError {
            path: format!("{p}/{field}"),
            message,
        };
        if self.kind == "remote" {
            let uri: Uri = self
                .url
                .parse()
                .map_err(|_| error("url", "invalid rule-set URL"))?;
            Target::from_http_uri(&uri).map_err(|_| error("url", "invalid rule-set URL"))?;
            if !self.http_client.detour.is_empty()
                && !outbounds.contains_key(&self.http_client.detour)
            {
                return Err(error("http_client/detour", "unknown rule-set outbound"));
            }
            self.interval = interval(&self.update_interval)
                .ok_or_else(|| error("update_interval", "unsupported rule-set interval"))?;
            // Derived from URL and tag, not their literal bytes. The sing-box bbolt file is never opened.
            if let Some(path) = cache {
                use sha2::{Digest, Sha256};
                let mut h = Sha256::new();
                h.update(self.tag.as_bytes());
                h.update([0]);
                h.update(self.url.as_bytes());
                let mut cache_path = path.as_os_str().to_os_string();
                cache_path.push(format!(
                    ".mvpn-srs-{}",
                    h.finalize()
                        .iter()
                        .map(|b| format!("{b:02x}"))
                        .collect::<String>()
                ));
                self.cache = Some(cache_path.into());
            }
        }
        let file = if self.kind == "local" {
            &self.path
        } else {
            &self.initial_path
        };
        if let Some(path) = file {
            self.seed = Some(Arc::new(read_set(&base.join(path)).map_err(|_| {
                error(
                    if self.kind == "local" {
                        "path"
                    } else {
                        "initial_path"
                    },
                    "cannot read supported SRS destination IP set",
                )
            })?));
        }
        Ok(())
    }
}
fn interval(text: &str) -> Option<Duration> {
    if matches!(text, "" | "0s") {
        return Some(Duration::from_secs(86400));
    }
    let (n, suffix) = text.split_at(text.find(|ch: char| !ch.is_ascii_digit())?);
    let scale = match suffix {
        "s" => 1,
        "m" => 60,
        "h" => 3600,
        "d" => 86400,
        _ => return None,
    };
    let sec = n.parse::<u64>().ok()?.checked_mul(scale)?;
    (1..=31_536_000)
        .contains(&sec)
        .then(|| Duration::from_secs(sec))
}
fn read_set(path: &Path) -> io::Result<GeoSet> {
    GeoSet::parse(&crate::config::read_regular_file(path, MAX_FILE)?)
}
#[derive(Default)]
pub(crate) struct Table {
    data: RwLock<Arc<HashMap<String, Loaded>>>,
}
pub(crate) struct View(Arc<HashMap<String, Loaded>>);
impl View {
    pub fn matches(&self, tag: &str, addresses: &[IpAddr]) -> bool {
        self.0
            .get(tag)
            .is_some_and(|loaded| loaded.set.matches(addresses))
    }
}
#[derive(Clone)]
struct Loaded {
    set: Arc<GeoSet>,
    updated: Option<SystemTime>,
}
/// Preparing a revision creates only disposable temporary files. Publication is
/// synchronous so the owning engine can check and hold its network generation.
pub(crate) struct PendingSet {
    tag: String,
    set: Arc<GeoSet>,
    file: Option<(tempfile::NamedTempFile, PathBuf)>,
}
impl Table {
    pub fn new(specs: &[Spec]) -> Self {
        let table = Self::default();
        for spec in specs {
            let cached = spec.cache.as_deref().and_then(|path| {
                Some((
                    Arc::new(read_set(path).ok()?),
                    Some(path.metadata().ok()?.modified().ok()?),
                ))
            });
            if let Some((set, updated)) =
                cached.or_else(|| spec.seed.clone().map(|seed| (seed, None)))
            {
                Arc::make_mut(&mut table.data.write().unwrap())
                    .insert(spec.tag.clone(), Loaded { set, updated });
            }
        }
        table
    }
    pub fn view(&self) -> View {
        View(self.data.read().unwrap().clone())
    }
    pub fn inherit(&self, old: &crate::engine::Snapshot, specs: &[Spec]) {
        let old_data = old.sets.view();
        let mut data = self.data.write().unwrap();
        for spec in specs.iter().filter(|s| s.kind == "remote") {
            if old.cfg.route.rule_set.iter().any(|s| {
                s.tag == spec.tag
                    && s.url == spec.url
                    && s.http_client.detour == spec.http_client.detour
                    && s.cache == spec.cache
            }) && let Some(previous) = old_data.0.get(&spec.tag).filter(|v| v.updated.is_some())
                && data
                    .get(&spec.tag)
                    .is_none_or(|v| v.updated < previous.updated)
            {
                Arc::make_mut(&mut data).insert(spec.tag.clone(), previous.clone());
            }
        }
    }
    pub fn missing(&self, specs: &[Spec]) -> bool {
        let current = self.data.read().unwrap();
        specs.iter().any(|s| !current.contains_key(&s.tag))
    }
    pub async fn prepare(&self, ctx: &Context) -> io::Result<Vec<PendingSet>> {
        let mut pending = Vec::new();
        for spec in &ctx.snapshot.cfg.route.rule_set {
            if !self.data.read().unwrap().contains_key(&spec.tag) {
                pending.push(Self::fetch(ctx, spec).await?);
            }
        }
        Ok(pending)
    }
    pub fn remote<'a>(&self, specs: &'a [Spec]) -> impl Iterator<Item = &'a Spec> {
        specs.iter().filter(|s| s.kind == "remote")
    }
    pub fn due(&self, spec: &Spec) -> Duration {
        let updated = self
            .data
            .read()
            .unwrap()
            .get(&spec.tag)
            .and_then(|v| v.updated);
        updated.map_or(Duration::ZERO, |at| {
            spec.interval
                .saturating_sub(at.elapsed().unwrap_or_default())
        })
    }
    pub async fn fetch(ctx: &Context, spec: &Spec) -> io::Result<PendingSet> {
        let bytes = tokio::time::timeout(Duration::from_secs(15), download(ctx, spec)).await??;
        let path = spec.cache.clone();
        let prepared = tokio::task::spawn_blocking(move || {
            let set = GeoSet::parse(&bytes)?;
            let pending = if let Some(path) = path {
                use std::io::Write;
                let dir = path
                    .parent()
                    .filter(|p| !p.as_os_str().is_empty())
                    .unwrap_or(Path::new("."));
                let mut file = tempfile::NamedTempFile::new_in(dir)?;
                file.write_all(&bytes)?;
                file.as_file().sync_all()?;
                Some((file, path))
            } else {
                None
            };
            Ok::<_, io::Error>((set, pending))
        })
        .await
        .map_err(io::Error::other)??;
        let (set, file) = prepared;
        Ok(PendingSet {
            tag: spec.tag.clone(),
            set: Arc::new(set),
            file,
        })
    }
    pub fn publish(&self, updates: impl IntoIterator<Item = PendingSet>) -> io::Result<()> {
        let mut changed = Vec::new();
        for update in updates {
            if let Some((file, path)) = update.file {
                file.persist(path).map_err(|e| e.error)?;
            }
            changed.push((
                update.tag,
                Loaded {
                    set: update.set,
                    updated: Some(SystemTime::now()),
                },
            ));
        }
        if !changed.is_empty() {
            Arc::make_mut(&mut self.data.write().unwrap()).extend(changed);
        }
        Ok(())
    }
    pub fn retry(&self, spec: &Spec) -> Duration {
        spec.interval.min(Duration::from_secs(60))
    }
}
async fn download(ctx: &Context, spec: &Spec) -> io::Result<Bytes> {
    let uri: Uri = spec
        .url
        .parse()
        .map_err(|_| invalid("invalid rule-set URL"))?;
    let authority = uri
        .authority()
        .ok_or_else(|| invalid("missing rule-set host"))?;
    let https = uri.scheme_str() == Some("https");
    let target = Target::from_http_uri(&uri)?;
    let detour = (!spec.http_client.detour.is_empty()).then_some(spec.http_client.detour.as_str());
    let mut stream: Stream = ctx.dial_tag(&target, detour).await?;
    if https {
        let roots = RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        let client = rustls::ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .map_err(io::Error::other)?
        .with_root_certificates(roots)
        .with_no_client_auth();
        let name =
            ServerName::try_from(target.host).map_err(|_| invalid("invalid rule-set TLS name"))?;
        stream = Box::new(
            TlsConnector::from(Arc::new(client))
                .connect(name, stream)
                .await?,
        );
    }
    let (mut client, conn) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
        .await
        .map_err(io::Error::other)?;
    let _driver = AbortOnDropHandle::new(tokio::spawn(conn));
    let req = Request::get(uri.path_and_query().map_or("/", |p| p.as_str()))
        .header(HOST, authority.as_str())
        .body(Empty::<Bytes>::new())
        .map_err(io::Error::other)?;
    let response = client.send_request(req).await.map_err(io::Error::other)?;
    if response.status() != hyper::StatusCode::OK {
        return Err(invalid("rule-set server did not return HTTP 200"));
    }
    let data = Limited::new(response.into_body(), MAX_FILE)
        .collect()
        .await
        .map_err(|_| invalid("invalid or oversized rule-set response"))?
        .to_bytes();
    Ok(data)
}
