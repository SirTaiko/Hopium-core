use crate::diagnostics::{self, Phase, stage};
use crate::send_window::Budget;
use bytes::Bytes;
use tokio_util::{sync::CancellationToken, task::TaskTracker};
use tracing::Instrument;
mod runtime;
use quinn::{Connection, Endpoint, RecvStream, SendStream, crypto::rustls::QuicServerConfig};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject};
#[cfg(target_os = "linux")]
use std::sync::Weak;
use std::{io, net::SocketAddr, sync::Arc, time::Duration};
use subtle::ConstantTimeEq;
#[cfg(target_os = "linux")]
mod sockets;
#[cfg(target_os = "linux")]
pub use sockets::{UdpIntake, UdpReceiver};
use tokio::{
    sync::{Mutex, mpsc, watch},
    task::{JoinHandle, JoinSet},
};

use crate::{Stream, UdpSession, deadline, invalid, transport, udp::Router, valid_password, wire};

#[derive(Clone)]
pub struct ServerConfig {
    transmit_bytes_per_second: u64,
    bbr_profile: crate::BbrProfile,
    receive_bytes_per_second: u64,
    ignore_client_bandwidth: bool,
    stream_send_budget: usize,
    stream_receive_window: u32,
    #[cfg(test)]
    pub(crate) disable_gso: bool,
    crypto: quinn::ServerConfig,
    #[cfg(target_os = "linux")]
    udp_sockets: usize,
    #[cfg(target_os = "linux")]
    parallel_intake: bool,
    #[cfg(target_os = "linux")]
    udp_buffers: sockets::Buffers,
    #[cfg(target_os = "linux")]
    udp_receiver: Option<Arc<UdpReceiver>>,
    passwords: Arc<Vec<String>>,
}

impl ServerConfig {
    pub fn new(cert_pem: &str, key_pem: &str, passwords: Vec<String>) -> io::Result<Self> {
        if passwords.is_empty()
            || passwords.len() > 1024
            || passwords.iter().any(|p| !valid_password(p))
        {
            return Err(invalid("invalid Hysteria2 users"));
        }
        let chain = CertificateDer::pem_slice_iter(cert_pem.as_bytes())
            .collect::<Result<Vec<_>, _>>()
            .map_err(|_| invalid("invalid TLS certificate PEM"))?;
        let key = PrivateKeyDer::from_pem_slice(key_pem.as_bytes())
            .map_err(|_| invalid("invalid TLS key PEM"))?;
        let mut tls = rustls::ServerConfig::builder_with_provider(crate::crypto_provider())
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(io::Error::other)?
            .with_no_client_auth()
            .with_single_cert(chain, key)
            .map_err(|_| invalid("invalid TLS certificate/key pair"))?;
        tls.alpn_protocols = vec![b"h3".to_vec()];
        let crypto = quinn::ServerConfig::with_crypto(Arc::new(
            QuicServerConfig::try_from(tls).map_err(io::Error::other)?,
        ));
        Ok(Self {
            transmit_bytes_per_second: 0,
            bbr_profile: Default::default(),
            receive_bytes_per_second: 0,
            ignore_client_bandwidth: false,
            stream_send_budget: 64 * 1024 * 1024,
            stream_receive_window: crate::STREAM_RECEIVE_WINDOW,
            #[cfg(test)]
            disable_gso: false,
            crypto,
            #[cfg(target_os = "linux")]
            udp_sockets: 1,
            #[cfg(target_os = "linux")]
            parallel_intake: false,
            #[cfg(target_os = "linux")]
            udp_buffers: Default::default(),
            #[cfg(target_os = "linux")]
            udp_receiver: None,
            passwords: Arc::new(passwords),
        })
    }

    /// Advertise this much receive credit per QUIC stream at the handshake.
    /// All streams remain subject to the connection-wide receive window.
    pub fn with_quic_stream_receive_window(mut self, bytes: u32) -> io::Result<Self> {
        self.stream_receive_window = crate::receive_credit(bytes)?;
        Ok(self)
    }

    /// Limit TCP stream payload retained for retransmission across the entire
    /// listener. The budget is in bytes, independent of QUIC flow control
    /// and UDP socket sizes. Leave room for at least two full send windows.
    pub fn with_stream_send_budget(mut self, bytes: usize) -> io::Result<Self> {
        if !(32 * 1024 * 1024..=256 * 1024 * 1024).contains(&bytes) {
            return Err(invalid("expected a stream send budget of 32 to 256 MiB"));
        }
        self.stream_send_budget = bytes;
        Ok(self)
    }

    /// Use a bounded SO_REUSEPORT group sharing one QUIC connection table.
    /// One socket keeps the default exclusive bind semantics.
    #[cfg(target_os = "linux")]
    pub fn with_udp_sockets(mut self, count: usize) -> io::Result<Self> {
        if !(1..=16).contains(&count) {
            return Err(invalid("expected 1 to 16 UDP sockets"));
        }
        self.udp_sockets = count;
        Ok(self)
    }

    /// Per-socket Linux requests in bytes, before kernel doubling/clamping.
    /// None preserves larger inherited values and the normal burst minimum.
    #[cfg(target_os = "linux")]
    pub fn with_udp_buffers(
        mut self,
        receive: Option<usize>,
        send: Option<usize>,
    ) -> io::Result<Self> {
        for bytes in [receive, send].into_iter().flatten() {
            crate::socket_buffer::validate(bytes)?;
        }
        self.udp_buffers = sockets::Buffers { receive, send };
        Ok(self)
    }

    /// Run socket readiness and the endpoint driver on this receiver.
    /// Use the same receiver for multiple listeners to share one thread.
    #[cfg(target_os = "linux")]
    pub fn with_udp_receiver(mut self, receiver: Arc<UdpReceiver>) -> Self {
        self.udp_receiver = Some(receiver);
        self
    }

    /// Opt into independent reads on a 2–4 socket group. This never changes
    /// the thread, socket or peer settings. Inspect [`Server::udp_intake`] after bind.
    #[cfg(target_os = "linux")]
    pub fn with_parallel_intake(mut self, enabled: bool) -> Self {
        self.parallel_intake = enabled;
        self
    }

    /// Select the adaptive sender used when the Hysteria bandwidth negotiation chooses BBR.
    pub fn with_bbr(mut self, profile: crate::BbrProfile) -> Self {
        self.bbr_profile = profile;
        self
    }

    /// Convenience for callers that receive a profile name.
    pub fn with_bbr_profile(self, name: &str) -> io::Result<Self> {
        Ok(self.with_bbr(crate::BbrProfile::parse(name)?))
    }

    /// Configure sing-box maximum server transmit/receive rates and the client-bandwidth policy.
    pub fn with_bandwidth(
        mut self,
        up_mbps: u64,
        down_mbps: u64,
        ignore_client_bandwidth: bool,
    ) -> io::Result<Self> {
        self.transmit_bytes_per_second = crate::congestion::bytes_per_second(up_mbps)?;
        self.receive_bytes_per_second = crate::congestion::bytes_per_second(down_mbps)?;
        self.ignore_client_bandwidth = ignore_client_bandwidth;
        Ok(self)
    }
}

/// Authenticated requests from all accepted QUIC connections.
pub enum Request {
    Tcp(TcpRequest),
    Udp(UdpSession),
}

pub struct TcpRequest {
    setup: tracing::Span,
    destination: String,
    stream: Stream,
}

impl TcpRequest {
    #[doc(hidden)]
    pub fn setup_span(&self) -> tracing::Span {
        self.setup.clone()
    }

    pub fn destination(&self) -> &str {
        &self.destination
    }

    /// Acknowledge only after the caller has successfully opened its chosen outbound.
    pub async fn accept(mut self) -> io::Result<Stream> {
        stage(
            "server.confirm",
            self.stream.send.write_chunk(Bytes::from_static(&[0, 0, 0])),
        )
        .await
        .map_err(io::Error::other)?;
        Ok(self.stream)
    }

    pub async fn reject(mut self) -> io::Result<()> {
        self.stream
            .send
            .write_chunk(Bytes::from_static(&[1, 0, 0]))
            .await
            .map_err(io::Error::other)?;
        self.stream.send.finish().map_err(io::Error::other)
    }
}

/// Limits sampled together when accepting a QUIC connection. Existing
/// connections retain their per-session budget across profile changes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ServerLimits {
    pub peers: usize,
    /// Raise the normal datagram budget for inbound UDP bursts only.
    pub udp_burst: bool,
}

pub struct Server {
    endpoint: Endpoint,
    #[cfg(target_os = "linux")]
    intake: UdpIntake,
    requests: Mutex<mpsc::Receiver<Request>>,
    driver: JoinHandle<()>,
    tasks: TaskTracker,
    stopped: CancellationToken,
}

// A completed task remains in JoinSet until joined. Only pay for
// synchronous reaping when dispatch would otherwise reject a new arrival.
fn has_room<T: 'static>(tasks: &mut JoinSet<T>, limit: usize) -> bool {
    while tasks.len() >= limit && tasks.try_join_next().is_some() {}
    tasks.len() < limit
}

impl Server {
    pub fn bind(addr: SocketAddr, config: ServerConfig) -> io::Result<Self> {
        Self::bind_with_peer_limit(addr, config, watch::channel(32).1)
    }

    /// Limit simultaneous QUIC peers, including handshakes. Lowering the
    /// limit only affects new peers, leaving established sessions intact.
    pub fn bind_with_peer_limit(
        addr: SocketAddr,
        config: ServerConfig,
        limit: watch::Receiver<usize>,
    ) -> io::Result<Self> {
        Self::bind_with_limits(addr, config, move || ServerLimits {
            peers: *limit.borrow(),
            udp_burst: false,
        })
    }

    /// The callback runs synchronously on the accept task and must not block.
    pub fn bind_with_limits(
        addr: SocketAddr,
        config: ServerConfig,
        limits: impl Fn() -> ServerLimits + Send + 'static,
    ) -> io::Result<Self> {
        let runtime =
            quinn::default_runtime().ok_or_else(|| io::Error::other("no async runtime found"))?;
        #[cfg(not(target_os = "linux"))]
        let (endpoint, tasks) = {
            let tasks = TaskTracker::new();
            let endpoint = Endpoint::new(
                Default::default(),
                Some(config.crypto.clone()),
                std::net::UdpSocket::bind(addr)?,
                Arc::new(runtime::Tracked {
                    runtime,
                    tasks: tasks.clone(),
                }),
            )?;
            (endpoint, tasks)
        };
        #[cfg(target_os = "linux")]
        let (endpoint, intake, tasks) = {
            // Eligibility depends on the application pool, even though
            // server reads and CID dispatch run independently of it.
            let readers = config.udp_receiver.as_deref().map(|receiver| {
                (
                    tokio::runtime::Handle::current().metrics().num_workers(),
                    receiver,
                )
            });
            let _context = config.udp_receiver.as_ref().map(|r| r.enter());
            tracing::info!(dedicated = _context.is_some(), "Hysteria2 UDP receiver");
            let (socket, intake) = sockets::bind(
                addr,
                config.udp_sockets,
                config.udp_buffers,
                runtime.as_ref(),
                readers,
                config.parallel_intake,
            )?;
            tracing::info!(
                requested = intake.requested(), sockets = intake.sockets(),
                parallel_readers = intake.readers(), fallback = ?intake.fallback(),
                "Hysteria2 UDP intake"
            );
            let tasks = intake.tasks.clone();
            let endpoint = Endpoint::new_with_abstract_socket(
                Default::default(),
                Some(config.crypto.clone()),
                socket,
                Arc::new(runtime::Tracked {
                    runtime,
                    tasks: tasks.clone(),
                }),
            )?;
            (endpoint, intake, tasks)
        };
        let (sender, receiver) = mpsc::channel(64);
        let incoming = endpoint.clone();
        let credit = crate::credit::Pool::listener(config.stream_send_budget);
        tracing::info!(
            bytes = config.stream_send_budget,
            "Hysteria2 stream send budget"
        );
        let stopped = CancellationToken::new();
        // Install before spawn so an unpolled, cancelled accept task also signals.
        let guard = stopped.clone().drop_guard();
        let tracker = tasks.clone();
        let driver = tasks.spawn(async move {
            let _guard = guard;
            let mut peers = JoinSet::new();
            loop {
                tokio::select! {
                    conn = incoming.accept() => {
                        let Some(conn) = conn else { break };
                        let limits = limits();
                        if !has_room(&mut peers, limits.peers) {
                            tracing::debug!(peers=peers.len(),limit=limits.peers,"peer refused");
                            conn.refuse(); continue;
                        }
                        let span=diagnostics::span("server");
                        if tracing::enabled!(tracing::Level::DEBUG) {
                            let peer=conn.remote_address();
                            tracing::debug!(parent:&span, peers=peers.len(),limit=limits.peers,udp_id=peer.ip().is_loopback().then(||peer.port()),"peer admitted");
                        }
                        let schedule=Phase::new("server.dispatch");
                        let sender = sender.clone();
                        let config = config.clone();
                        let credit = credit.clone();
                        let children = tracker.clone();
                        peers.spawn(tracker.track_future(async move {
                            schedule.finish(true);
                            let rate = Arc::new(crate::congestion::Rate::new(config.bbr_profile));
                            let mut quic = config.crypto.clone();
                            quic.transport = Arc::new(transport(rate.clone(), config.stream_receive_window));
                            #[cfg(test)]
                            if config.disable_gso {
                                Arc::get_mut(&mut quic.transport).unwrap().enable_segmentation_offload(false);
                            }
                            let accept=Phase::new("server.accept_initial");
                            let connecting = conn.accept_with(Arc::new(quic));
                            accept.finish(connecting.is_ok());
                            let connecting=connecting.map_err(io::Error::other)?;
                            let conn = deadline("server.handshake",async {
                                stage("server.quic_tls",connecting).await.map_err(|error|{
                                    if matches!(error,quinn::ConnectionError::TimedOut) {diagnostics::expired("server.quic_idle");}
                                    io::Error::other(error)
                                })
                            }).await?;
                            serve_peer(conn, config, rate, sender, limits.udp_burst, credit, children).await
                        }.instrument(span)));
                    }
                    Some(_) = peers.join_next(), if !peers.is_empty() => {}
                }
            }
        });
        Ok(Self {
            endpoint,
            #[cfg(target_os = "linux")]
            intake,
            requests: Mutex::new(receiver),
            driver,
            tasks,
            stopped,
        })
    }

    /// Actual UDP intake selected at bind. The monitor does not own any socket.
    #[cfg(target_os = "linux")]
    pub fn udp_intake(&self) -> &UdpIntake {
        &self.intake
    }

    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.endpoint.local_addr()
    }

    fn closed_error(&self) -> io::Error {
        #[cfg(target_os = "linux")]
        if let Some(kind) = self.intake.failure() {
            return io::Error::new(kind, "Hysteria2 UDP reader failed");
        }
        io::Error::new(io::ErrorKind::BrokenPipe, "Hysteria2 listener stopped")
    }

    /// Wait for terminal listener failure, including while a request is
    /// waiting for admission. This does not consume any queued request.
    pub async fn closed(&self) -> io::Error {
        self.stopped.cancelled().await;
        self.closed_error()
    }

    pub async fn accept(&self) -> io::Result<Request> {
        tokio::select! {
            biased;
            error = self.closed() => Err(error),
            request = async {self.requests.lock().await.recv().await} =>
                request.ok_or_else(|| self.closed_error()),
        }
    }

    /// Stop this listener and wait until all its drivers and readers have
    /// released their sockets. A shared UDP runtime stays available to siblings.
    pub async fn shutdown(self) {
        let tasks = self.tasks.clone();
        drop(self);
        tasks.close();
        tasks.wait().await;
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        self.endpoint.close(0x100u32.into(), b"");
        self.driver.abort();
    }
}

// The connection keeps a weak reference. Each live TCP request owns
// one strong reference, so the relay can detect competing streams.
#[cfg(target_os = "linux")]
pub(crate) struct ActivePeer;

#[cfg(target_os = "linux")]
impl ActivePeer {
    fn acquire(slot: &mut Weak<Self>) -> Arc<Self> {
        slot.upgrade().unwrap_or_else(|| {
            let peer = Arc::new(Self);
            *slot = Arc::downgrade(&peer);
            peer
        })
    }

    pub(crate) fn contended(self: &Arc<Self>) -> bool {
        Arc::strong_count(self) > 1
    }
}

async fn serve_peer(
    conn: Connection,
    config: ServerConfig,
    rate: Arc<crate::congestion::Rate>,
    sender: mpsc::Sender<Request>,
    udp_burst: bool,
    credit: crate::credit::Pool,
    tracker: TaskTracker,
) -> io::Result<()> {
    // The H3 connection owns control streams. Keep it alive while the raw proxy streams
    // are active and let only one consumer accept bidirectional streams at any instant.
    let auth_expires = tokio::time::Instant::now() + crate::DEADLINE;
    let (_h3, mut auth) = deadline(
        "server.auth",
        stage("server.auth", authorize(&conn, &config, &rate)),
    )
    .await?;
    // Use a bounded retransmission queue on short paths. Both RTT and
    // concurrent senders can raise the budget for the rest of the session.
    let adaptive =
        cfg!(target_os = "linux") && matches!(rate.control(), crate::CongestionControl::Bbr(_));
    let mut budget = Budget::new(adaptive, conn.rtt());
    if budget.compact() {
        conn.set_send_window(budget.limit());
        tracing::debug!(bytes = budget.limit(), "Hysteria2 server send window");
    }
    let router = Router::new(conn.clone(), udp_burst);
    #[cfg(target_os = "linux")]
    let mut inbound_streams = Weak::new();
    let mut tasks = JoinSet::new();
    tasks.spawn(tracker.track_future({
        let sender = sender.clone();
        async move {
            // Dropping an unread auth stream sends STOP_SENDING(0). A
            // peer still writing its final HTTP/3 frame would see a reset
            // even after a valid response. Wait for FIN alongside UDP,
            // never delaying TCP, allocating another task or extending
            // the auth deadline. An actual request body is not needed.
            let datagrams = router.run(Some(sender));
            tokio::pin!(datagrams);
            tokio::select! {
                biased;
                result=tokio::time::timeout_at(auth_expires,auth.recv_data())=>{
                    match result {
                        Err(_) => diagnostics::expired("server.auth_fin"),
                        Ok(Err(_)) => tracing::debug!("closed auth receive stream"),
                        Ok(Ok(_)) => {}
                    }
                }
                _=&mut datagrams=>return Ok(()),
            }
            drop(auth);
            datagrams.await;
            Ok(())
        }
    }));
    let mut waiting = Some(Phase::new("server.first_stream"));
    loop {
        tokio::select! {
            streams = conn.accept_bi() => {
                if let Some(phase)=waiting.take() {phase.finish(streams.is_ok());}
                let (send, recv) = streams.map_err(io::Error::other)?;
                // One datagram router and up to 64 stream handshakes.
                if !has_room(&mut tasks, 65) { continue; }
                if budget.compact() && let Some(limit) = budget.opened(conn.rtt(), send.stopped()) {
                    conn.set_send_window(limit);
                    tracing::debug!(bytes=limit, "Hysteria2 server send window");
                }
                #[cfg(target_os = "linux")]
                let token = ActivePeer::acquire(&mut inbound_streams);
                let sender = sender.clone();
                let writer = credit.writer();
                let span=diagnostics::span("request");
                tasks.spawn(tracker.track_future(deadline("server.request", async move {
                    let request = stage("server.header",tcp_request(
                        send, recv,
                        #[cfg(target_os = "linux")]
                        token,
                        writer,
                    )).await?;
                    stage("server.request_queue",sender.send(Request::Tcp(request))).await.map_err(|_| invalid("Hysteria2 server closed"))
                }).instrument(span)));
            }
            // A long-running stream can migrate without opening a new stream.
            // Recheck only while there is an outstanding writer.
            _ = async { tokio::time::sleep(Duration::from_secs(1)).await }, if budget.writing() => {
                if let Some(limit) = budget.refresh(conn.rtt()) {
                    conn.set_send_window(limit);
                    tracing::debug!(bytes=limit, "Hysteria2 server send window");
                }
            }
            Some(_) = tasks.join_next(), if !tasks.is_empty() => {}
        }
    }
}

type AuthConnection = h3::server::Connection<h3_quinn::Connection, Bytes>;
type AuthRequest = h3::server::RequestStream<h3_quinn::BidiStream<Bytes>, Bytes>;

fn auth_builder() -> h3::server::Builder {
    let mut builder = h3::server::builder();
    builder.max_field_section_size(16_384);
    // The peer may release its HTTP/3 reader as soon as it sees
    // status 233. Avoid another optional write between HEADERS
    // and FIN, which can fail even after the response arrived.
    builder.send_grease(false);
    builder
}

async fn authorize(
    conn: &Connection,
    config: &ServerConfig,
    rate: &crate::congestion::Rate,
) -> io::Result<(AuthConnection, AuthRequest)> {
    let mut h3 = auth_builder()
        .build(h3_quinn::Connection::new(conn.clone()))
        .await
        .map_err(io::Error::other)?;
    let resolver = h3
        .accept()
        .await
        .map_err(io::Error::other)?
        .ok_or_else(|| invalid("missing Hysteria2 auth"))?;
    let (req, mut stream) = resolver.resolve_request().await.map_err(io::Error::other)?;
    let password = req
        .headers()
        .get("hysteria-auth")
        .map(|v| v.as_bytes())
        .unwrap_or_default();
    let matched = config
        .passwords
        .iter()
        .fold(0u8, |acc, p| acc | p.as_bytes().ct_eq(password).unwrap_u8());
    let requested = wire::peer_rate(req.headers());
    let valid = matched == 1
        && req.method() == http::Method::POST
        && req.uri().scheme_str() == Some("https")
        && req.uri().authority().map(|a| a.as_str()) == Some("hysteria")
        && req.uri().path_and_query().map(|v| v.as_str()) == Some("/auth")
        && requested <= crate::congestion::MAX_RATE
        && !(config.ignore_client_bandwidth
            && config.receive_bytes_per_second > 0
            && requested == 0);
    let response = if valid {
        let adaptive_only = config.ignore_client_bandwidth && config.receive_bytes_per_second == 0;
        let tx = if adaptive_only || requested == 0 {
            0
        } else if config.transmit_bytes_per_second == 0 {
            requested
        } else {
            requested.min(config.transmit_bytes_per_second)
        };
        rate.set(tx);
        let receive_header = if tx == 0 {
            "auto".to_owned()
        } else {
            config.receive_bytes_per_second.to_string()
        };
        let response = http::Response::builder()
            .status(233)
            .header("hysteria-udp", "true")
            .header("hysteria-cc-rx", receive_header);
        if rate.select_stream_turns(conn.stats().path.can_segment_udp) {
            response.header(wire::STREAM_TURN, "1")
        } else {
            response
        }
    } else {
        http::Response::builder().status(404)
    }
    .body(())
    .map_err(io::Error::other)?;
    stream
        .send_response(response)
        .await
        .map_err(io::Error::other)?;
    stream.finish().await.map_err(io::Error::other)?;
    if !valid {
        // Let the peer consume the HTTP error before closing QUIC. The enclosing deadline
        // also bounds clients which leave this request pending.
        conn.closed().await;
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "Hysteria2 authentication rejected",
        ));
    }
    Ok((h3, stream))
}

async fn tcp_request(
    send: SendStream,
    mut recv: RecvStream,
    #[cfg(target_os = "linux")] token: Arc<ActivePeer>,
    writer: crate::credit::Writer,
) -> io::Result<TcpRequest> {
    if wire::number(&mut recv).await? != 0x401 {
        return Err(invalid("invalid Hysteria2 stream type"));
    }
    let destination = String::from_utf8(wire::field(&mut recv, wire::MAX_ADDRESS).await?)
        .map_err(|_| invalid("invalid Hysteria2 destination"))?;
    wire::address(&destination)?;
    wire::field(&mut recv, 4096).await?;
    Ok(TcpRequest {
        setup: tracing::Span::current(),
        destination,
        stream: Stream {
            send,
            recv: crate::Receive::Ready(recv),
            _client: None,
            credit: Some(writer),
            #[cfg(target_os = "linux")]
            inbound_streams: Some(token),
        },
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn early_headers(
        conn: &Connection,
        force_optional_frame: bool,
    ) -> io::Result<(AuthConnection, AuthRequest)> {
        let mut builder = auth_builder();
        if force_optional_frame {
            builder.send_grease(true);
        }
        let mut h3: AuthConnection = builder
            .build(h3_quinn::Connection::new(conn.clone()))
            .await
            .map_err(io::Error::other)?;
        let resolver = h3
            .accept()
            .await
            .map_err(io::Error::other)?
            .expect("one auth stream");
        let (req, mut reply) = resolver.resolve_request().await.map_err(io::Error::other)?;
        assert_eq!(req.uri().path(), "/auth");
        let response = http::Response::builder()
            .status(233)
            .header("hysteria-udp", "true")
            .header("hysteria-cc-rx", "auto")
            .body(())
            .unwrap();
        reply
            .send_response(response)
            .await
            .map_err(io::Error::other)?;
        Ok((h3, reply))
    }

    #[tokio::test]
    async fn auth_response_can_finish_after_peer_releases_headers() -> io::Result<()> {
        tokio::time::timeout(Duration::from_secs(5), async {
            let cert = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()]).unwrap();
            let addr = SocketAddr::from(([127, 0, 0, 1], 0));
            let mut roots = rustls::RootCertStore::empty();
            roots.add(cert.cert.der().clone()).unwrap();
            let cfg = quinn::ServerConfig::with_single_cert(
                vec![cert.cert.der().clone()],
                rustls::pki_types::PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der())
                    .into(),
            )
            .unwrap();
            let server = Endpoint::server(cfg, addr)?;
            let mut client = Endpoint::client(addr)?;
            client.set_default_client_config(
                quinn::ClientConfig::with_root_certificates(Arc::new(roots)).unwrap(),
            );
            let (local, remote) = tokio::join!(
                client.connect(server.local_addr()?, "localhost").unwrap(),
                async { server.accept().await.unwrap().await }
            );
            let (local, remote) = (local.unwrap(), remote.unwrap());
            let (_driver, mut sender) = h3::client::builder()
                .send_grease(false)
                .build::<_, _, Bytes>(h3_quinn::Connection::new(local.clone()))
                .await
                .map_err(io::Error::other)?;
            let mut req = sender
                .send_request(
                    http::Request::post("https://hysteria/auth")
                        .body(())
                        .unwrap(),
                )
                .await
                .map_err(io::Error::other)?;
            req.finish().await.map_err(io::Error::other)?;
            let (_h3, mut reply) = early_headers(&remote, false).await?;
            assert_eq!(
                req.recv_response()
                    .await
                    .map_err(io::Error::other)?
                    .status()
                    .as_u16(),
                233
            );
            drop(req);
            // Exchange bytes on the next stream so the peer's STOP is
            // processed before finish. Do not rely on a scheduler sleep.
            let (mut send, mut recv) = local.open_bi().await.map_err(io::Error::other)?;
            send.write_all(b"a").await.map_err(io::Error::other)?;
            let (mut tx, mut rx) = remote.accept_bi().await.map_err(io::Error::other)?;
            let mut one = [0];
            rx.read_exact(&mut one).await.map_err(io::Error::other)?;
            assert_eq!(one, [b'a']);
            tx.write_all(b"b").await.map_err(io::Error::other)?;
            recv.read_exact(&mut one).await.map_err(io::Error::other)?;
            assert_eq!(one, [b'b']);
            reply
                .finish()
                .await
                .expect("auth reply attempted a late frame after headers");
            send.write_all(b"c").await.map_err(io::Error::other)?;
            rx.read_exact(&mut one).await.map_err(io::Error::other)?;
            assert_eq!(one, [b'c']);
            Ok::<_, io::Error>(())
        })
        .await?
    }

    #[tokio::test]
    async fn auth_client_allows_peer_to_finish_after_tcp_starts() -> io::Result<()> {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        tokio::time::timeout(Duration::from_secs(5), async {
            let cert = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()]).unwrap();
            let addr = SocketAddr::from(([127, 0, 0, 1], 0));
            let value = fastrand::u64(..).to_string();
            let cfg = ServerConfig::new(
                &cert.cert.pem(),
                &cert.signing_key.serialize_pem(),
                vec![value.clone()],
            )?;
            let server = Endpoint::server(cfg.crypto, addr)?;
            let client = crate::ClientConfig::new(
                "127.0.0.1".into(),
                server.local_addr()?.port(),
                "localhost".into(),
                value,
                Some(cert.cert.pem()),
            )?;
            let connecting = tokio::spawn(async move { client.connect().await });
            let remote = server
                .accept()
                .await
                .unwrap()
                .await
                .map_err(io::Error::other)?;
            let (_h3, mut reply) = early_headers(&remote, true).await?;
            // A successful response must already be sufficient to start TCP.
            let client = connecting.await.unwrap()?;
            let mut stream = client.open_tcp_fast("127.0.0.1:8001").await?;
            stream.write_all(b"x").await?;
            let (mut tx, mut rx) = remote.accept_bi().await.map_err(io::Error::other)?;
            assert_eq!(wire::number(&mut rx).await?, 0x401);
            let mut destination = [0; 14];
            assert_eq!(wire::number(&mut rx).await?, destination.len() as u64);
            rx.read_exact(&mut destination)
                .await
                .map_err(io::Error::other)?;
            assert_eq!(&destination, b"127.0.0.1:8001");
            let padding = wire::number(&mut rx).await? as usize;
            rx.read_exact(&mut vec![0; padding])
                .await
                .map_err(io::Error::other)?;
            let mut one = [0];
            rx.read_exact(&mut one).await.map_err(io::Error::other)?;
            assert_eq!(one, [b'x']);
            tx.write_all(&[0, 0, 0, b'y'])
                .await
                .map_err(io::Error::other)?;
            assert_eq!(stream.read_u8().await?, b'y');
            reply
                .finish()
                .await
                .expect("client stopped the pending auth response before FIN");
            stream.write_all(b"z").await?;
            stream.shutdown().await?;
            rx.read_exact(&mut one).await.map_err(io::Error::other)?;
            assert_eq!(one, [b'z']);
            assert_eq!(rx.read(&mut one).await.map_err(io::Error::other)?, None);
            tx.finish().map_err(io::Error::other)?;
            assert_eq!(stream.read(&mut one).await?, 0);
            Ok::<_, io::Error>(())
        })
        .await?
    }

    #[tokio::test(start_paused = true)]
    async fn handshake_timeout_and_cancellation_release_admission_slots() {
        let mut peers = JoinSet::new();
        let handshake = || deadline("test", std::future::pending::<io::Result<()>>());
        let cancelled = peers.spawn(handshake());
        let expired = peers.spawn(handshake());
        tokio::task::yield_now().await;
        assert!(!has_room(&mut peers, 2));
        cancelled.abort();
        while !cancelled.is_finished() {
            tokio::task::yield_now().await;
        }
        assert!(has_room(&mut peers, 2));
        assert!(!has_room(&mut peers, 1));
        tokio::time::advance(crate::DEADLINE).await;
        tokio::task::yield_now().await;
        assert!(expired.is_finished());
        assert!(has_room(&mut peers, 1));
    }

    #[tokio::test]
    async fn admission_reaps_only_completed_work_and_honours_a_lower_limit() {
        let mut tasks = JoinSet::new();
        let pending = tasks.spawn(std::future::pending::<()>());
        let done = tasks.spawn(async {});
        while !done.is_finished() {
            tokio::task::yield_now().await;
        }
        assert_eq!(tasks.len(), 2);
        assert!(has_room(&mut tasks, 2));
        assert_eq!(tasks.len(), 1);
        assert!(!has_room(&mut tasks, 1));
        assert!(!has_room(&mut tasks, 0));
        assert!(!pending.is_finished());
        pending.abort();
        while !pending.is_finished() {
            tokio::task::yield_now().await;
        }
        assert!(has_room(&mut tasks, 1));
        assert!(tasks.is_empty());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn only_live_requests_on_the_same_peer_trigger_fair_scheduling() {
        let mut slot = Weak::new();
        let first = ActivePeer::acquire(&mut slot);
        let other = ActivePeer::acquire(&mut Weak::new());
        assert!(!first.contended());
        let next = ActivePeer::acquire(&mut slot);
        assert!(first.contended() && next.contended());
        assert!(!other.contended());
        drop(first);
        assert!(!next.contended());
        drop(next);
        assert!(slot.upgrade().is_none());
        assert!(!ActivePeer::acquire(&mut slot).contended());
    }
}
