//! A loopback-only process adapter for the standalone CLI.
mod message;
mod dns {
    include!(concat!(env!("OUT_DIR"), "/daemon.DNSLookup.rs"));
}
mod modes {
    include!(concat!(env!("OUT_DIR"), "/daemon.StartedService.rs"));
}
mod runtime {
    include!(concat!(env!("OUT_DIR"), "/daemon.RuntimeConfig.rs"));
}
mod traffic {
    include!(concat!(env!("OUT_DIR"), "/daemon.RouteTraffic.rs"));
}

use crate::Document;
use dns::d_n_s_lookup_server as dns_service;
use futures_util::{Stream, stream};
use hopium_core::{Apply, Config, Control, Engine, MAX_CONFIG_BYTES, Mode};
use message::*;
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::{
    io,
    path::{Path, PathBuf},
    pin::Pin,
    sync::{Arc, RwLock},
    time::{Duration, Instant},
};
use subtle::ConstantTimeEq;
use tokio::{net::TcpListener, sync::Mutex, task::JoinHandle};
use tokio_stream::wrappers::TcpListenerStream;
use tokio_util::sync::CancellationToken;
use tonic::{
    Request, Response, Status,
    service::{Interceptor, interceptor::InterceptorLayer},
};

const DESKTOP_SELECTOR: &str = "vpn-select";
const GRPC_MESSAGE_LIMIT: usize = 16 * 1024;
type Rpc<T> = Result<Response<T>, Status>;
type Updates<T> = Pin<Box<dyn Stream<Item = Result<T, Status>> + Send>>;

fn settings(json: &Value) -> Option<&Value> {
    json.get("services")?.get(0)
}

pub(super) struct Prepared {
    socket: TcpListener,
    settings: Value,
    authorization: String,
    pending_file: Option<PathBuf>,
}

impl Prepared {
    pub async fn bind(
        config: &Config,
        json: &Value,
        source: Option<&Path>,
    ) -> io::Result<Option<Self>> {
        let Some(settings) = settings(json) else {
            return Ok(None);
        };
        let address = config
            .api_listener()
            .filter(|address| address.ip().is_loopback())
            .ok_or_else(|| io::Error::other("management service requires a loopback listener"))?;
        let secret = settings["secret"]
            .as_str()
            .ok_or_else(|| io::Error::other("missing management service secret"))?;
        let socket = TcpListener::bind(address).await?;
        let authorization = format!("Bearer {secret}");
        let pending_file = source.map(|path| {
            let mut name = path.as_os_str().to_owned();
            name.push(".pending");
            PathBuf::from(name)
        });
        Ok(Some(Self {
            socket,
            settings: settings.clone(),
            authorization,
            pending_file,
        }))
    }

    pub fn start(self, engine: Arc<Engine>, digest: [u8; 32]) -> Service {
        use dns_service::DNSLookupServer;
        use modes::started_service_server::StartedServiceServer;
        use runtime::runtime_config_server::RuntimeConfigServer;
        use traffic::route_traffic_server::RouteTrafficServer;

        let inner = Arc::new(Inner {
            engine,
            settings: self.settings,
            pending_file: self.pending_file,
            stop: CancellationToken::new(),
            apply_lock: Mutex::new(()),
            digest: RwLock::new(digest),
        });
        let api = Api(inner.clone());
        let shutdown = inner.stop.clone();
        let task = tokio::spawn(async move {
            tonic::transport::Server::builder()
                .max_concurrent_streams(32)
                .layer(InterceptorLayer::new(Bearer(self.authorization.into())))
                .add_service(
                    StartedServiceServer::new(api.clone())
                        .max_decoding_message_size(GRPC_MESSAGE_LIMIT),
                )
                .add_service(
                    DNSLookupServer::new(api.clone()).max_decoding_message_size(GRPC_MESSAGE_LIMIT),
                )
                .add_service(
                    RuntimeConfigServer::new(api.clone())
                        .max_decoding_message_size(GRPC_MESSAGE_LIMIT),
                )
                .add_service(
                    RouteTrafficServer::new(api).max_decoding_message_size(GRPC_MESSAGE_LIMIT),
                )
                .serve_with_incoming_shutdown(
                    TcpListenerStream::new(self.socket),
                    shutdown.cancelled_owned(),
                )
                .await
        });
        Service {
            inner,
            task: Some(task),
        }
    }
}

pub(super) fn initial_control(json: &Value) -> Control {
    if settings(json).is_none() {
        return Control::default();
    }
    let selector_exists = json["outbounds"].as_array().is_some_and(|entries| {
        entries.iter().any(|entry| {
            entry["type"] == "selector"
                && entry["tag"] == DESKTOP_SELECTOR
                && entry["outbounds"]
                    .as_array()
                    .is_some_and(|members| members.iter().any(|member| member == "direct"))
        }) && entries
            .iter()
            .any(|entry| entry["type"] == "direct" && entry["tag"] == "direct")
    });
    if selector_exists {
        Control {
            mode: Some(Mode::Direct),
            selectors: [(DESKTOP_SELECTOR.into(), "direct".into())].into(),
            ..Default::default()
        }
    } else {
        Control::default()
    }
}

pub(super) struct Service {
    inner: Arc<Inner>,
    task: Option<JoinHandle<Result<(), tonic::transport::Error>>>,
}
impl Service {
    #[cfg(unix)]
    pub async fn reload(&self, document: Document) -> io::Result<Apply> {
        self.inner.replace(document, Control::default()).await
    }

    pub async fn stop(mut self) -> io::Result<()> {
        self.inner.stop.cancel();
        let mut task = self.task.take().unwrap();
        match tokio::time::timeout(Duration::from_secs(3), &mut task).await {
            Ok(result) => result?.map_err(io::Error::other),
            Err(_) => {
                task.abort();
                let _ = task.await;
                Ok(())
            }
        }
    }
}
impl Drop for Service {
    fn drop(&mut self) {
        self.inner.stop.cancel();
        if let Some(task) = self.task.take() {
            task.abort();
        }
    }
}

struct Inner {
    engine: Arc<Engine>,
    settings: Value,
    pending_file: Option<PathBuf>,
    stop: CancellationToken,
    apply_lock: Mutex<()>,
    digest: RwLock<[u8; 32]>,
}
impl Inner {
    #[cfg(unix)]
    async fn replace(&self, document: Document, control: Control) -> io::Result<Apply> {
        let _lock = self.apply_lock.lock().await;
        self.replace_locked(document, control).await
    }

    async fn replace_locked(&self, document: Document, control: Control) -> io::Result<Apply> {
        if settings(&document.json) != Some(&self.settings) {
            return Ok(Apply::RestartRequired);
        }
        let revision = self.engine.status().revision;
        let result = self
            .engine
            .apply_controlled(document.config, Some(revision), control)
            .await?;
        if matches!(result, Apply::Applied(_)) {
            *self.digest.write().unwrap() = document.digest;
        }
        Ok(result)
    }
}

#[derive(Clone)]
struct Bearer(Arc<str>);
impl Interceptor for Bearer {
    fn call(&mut self, request: Request<()>) -> Result<Request<()>, Status> {
        let supplied = request
            .metadata()
            .get("authorization")
            .map(|v| v.as_encoded_bytes());
        if supplied.is_some_and(|value| bool::from(self.0.as_bytes().ct_eq(value))) {
            Ok(request)
        } else {
            Err(Status::unauthenticated("invalid authorization"))
        }
    }
}

#[derive(Clone)]
struct Api(Arc<Inner>);

#[tonic::async_trait]
impl modes::started_service_server::StartedService for Api {
    async fn get_clash_mode_status(&self, _req: Request<Empty>) -> Rpc<Modes> {
        Ok(Response::new(Modes {
            available: vec!["Rule".into(), "Direct".into()],
            current: self.0.engine.status().mode.as_str().into(),
        }))
    }

    async fn set_clash_mode(&self, req: Request<ModeRequest>) -> Rpc<Empty> {
        let mode = match req.into_inner().mode.as_str() {
            value if value.eq_ignore_ascii_case("rule") => Mode::Rule,
            value if value.eq_ignore_ascii_case("direct") => Mode::Direct,
            _ => return Err(Status::invalid_argument("unsupported routing mode")),
        };
        self.0
            .engine
            .control(Control {
                mode: Some(mode),
                ..Default::default()
            })
            .map_err(|_| Status::failed_precondition("cannot change routing mode"))?;
        Ok(Response::new(Empty {}))
    }

    async fn select_outbound(&self, req: Request<Selection>) -> Rpc<Empty> {
        let selection = req.into_inner();
        self.0
            .engine
            .select(&selection.group, &selection.member)
            .map_err(|_| Status::failed_precondition("unknown selector or member"))?;
        Ok(Response::new(Empty {}))
    }

    async fn close_all_connections(&self, _req: Request<Empty>) -> Rpc<Empty> {
        self.0.engine.close_all();
        Ok(Response::new(Empty {}))
    }

    type SubscribeGroupsStream = Updates<Groups>;
    async fn subscribe_groups(&self, _req: Request<Empty>) -> Rpc<Self::SubscribeGroupsStream> {
        let interval = tokio::time::interval(Duration::from_millis(250));
        let events = stream::unfold(
            (self.0.clone(), interval, None),
            |(state, mut interval, mut previous)| async move {
                loop {
                    tokio::select! {
                        biased;
                        _ = state.stop.cancelled() => return None,
                        _ = interval.tick() => {}
                    }
                    let entries = state
                        .engine
                        .groups()
                        .into_iter()
                        .map(|group| {
                            let members = group
                                .members
                                .into_iter()
                                .map(|tag| Member {
                                    delay_ms: group.delays.get(&tag).map_or(0, |time| {
                                        time.as_millis().clamp(1, i32::MAX as u128) as i32
                                    }),
                                    tag,
                                })
                                .collect();
                            Group {
                                tag: group.tag,
                                kind: group.kind.into(),
                                can_select: group.kind == "selector",
                                selected: group.selected.unwrap_or_default(),
                                members,
                            }
                        })
                        .collect();
                    let next = Groups { entries };
                    if previous.as_ref() != Some(&next) {
                        previous = Some(next.clone());
                        return Some((Ok(next), (state, interval, previous)));
                    }
                }
            },
        );
        Ok(Response::new(Box::pin(events)))
    }
}

#[tonic::async_trait]
impl dns_service::DNSLookup for Api {
    async fn lookup_ipv4(&self, req: Request<Lookup>) -> Rpc<Addresses> {
        let query = req.into_inner();
        let resolver = (!query.resolver.is_empty()).then_some(query.resolver.as_str());
        let addresses = self
            .0
            .engine
            .lookup_ipv4(&query.name, resolver)
            .await
            .map_err(|_| Status::unavailable("DNS lookup failed"))?;
        Ok(Response::new(Addresses {
            ipv4: addresses.iter().map(ToString::to_string).collect(),
        }))
    }
}

#[tonic::async_trait]
impl runtime::runtime_config_server::RuntimeConfig for Api {
    async fn apply(&self, req: Request<ApplyConfig>) -> Rpc<Empty> {
        let request = req.into_inner();
        let digest: [u8; 32] = request
            .digest
            .try_into()
            .map_err(|_| Status::invalid_argument("expected SHA-256 digest"))?;
        let Some(path) = self.0.pending_file.as_deref() else {
            return Err(Status::failed_precondition(
                "apply requires a single configuration file",
            ));
        };
        let control = Control {
            selectors: (!request.outbound.is_empty())
                .then(|| (DESKTOP_SELECTOR.into(), request.outbound))
                .into_iter()
                .collect(),
            ..Default::default()
        };
        let _lock = self.0.apply_lock.lock().await;
        if *self.0.digest.read().unwrap() == digest {
            self.0
                .engine
                .control(control)
                .map_err(|_| Status::failed_precondition("unknown selector or member"))?;
            return Ok(Response::new(Empty {}));
        }
        let pending = crate::input::read_regular_file(path, MAX_CONFIG_BYTES)
            .map_err(|_| Status::failed_precondition("cannot read staged configuration"))?;
        if !bool::from(Sha256::digest(&pending).as_slice().ct_eq(&digest)) {
            return Err(Status::failed_precondition(
                "staged configuration digest differs",
            ));
        }
        let text = std::str::from_utf8(&pending)
            .map_err(|_| Status::invalid_argument("invalid configuration encoding"))?;
        let (config, json) = Config::parse_document(text)
            .map_err(|_| Status::invalid_argument("invalid staged configuration"))?;
        match self
            .0
            .replace_locked(
                Document {
                    config,
                    json,
                    digest,
                },
                control,
            )
            .await
            .map_err(|_| Status::failed_precondition("staged configuration could not be applied"))?
        {
            Apply::Applied(_) => Ok(Response::new(Empty {})),
            Apply::RestartRequired => Err(Status::failed_precondition(
                "configuration requires restart",
            )),
        }
    }

    async fn status(&self, _req: Request<Empty>) -> Rpc<Revision> {
        let digest = self.0.digest.read().unwrap().to_vec();
        Ok(Response::new(Revision { digest }))
    }
}

#[tonic::async_trait]
impl traffic::route_traffic_server::RouteTraffic for Api {
    type SubscribeStream = Updates<Totals>;
    async fn subscribe(&self, _req: Request<Empty>) -> Rpc<Self::SubscribeStream> {
        let interval = tokio::time::interval(Duration::from_secs(1));
        let values = stream::unfold(
            (self.0.clone(), interval, None),
            |(state, mut interval, previous)| async move {
                tokio::select! {
                    biased;
                    _ = state.stop.cancelled() => return None,
                    _ = interval.tick() => {}
                }
                let now = Instant::now();
                let counts = state.engine.route_traffic();
                let elapsed = previous.map_or(0, |previous| {
                    now.duration_since(previous)
                        .as_nanos()
                        .min(u128::from(u64::MAX)) as u64
                });
                Some((
                    Ok(Totals {
                        proxy_tx: counts.proxy_upload,
                        proxy_rx: counts.proxy_download,
                        direct_tx: counts.direct_upload,
                        direct_rx: counts.direct_download,
                        elapsed,
                    }),
                    (state, interval, Some(now)),
                ))
            },
        );
        Ok(Response::new(Box::pin(values)))
    }
}
