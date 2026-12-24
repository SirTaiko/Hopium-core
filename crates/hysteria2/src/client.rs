use crate::diagnostics::{expired, stage};
use crate::{Stream, UdpSession, deadline, invalid, transport, udp::Router, valid_password, wire};
use bytes::Bytes;
use futures_util::{FutureExt, StreamExt, stream::FuturesUnordered};
use quinn::{Connection, Endpoint, crypto::rustls::QuicClientConfig};
use rustls::{
    RootCertStore,
    pki_types::{CertificateDer, ServerName, pem::PemObject},
};
use std::{
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
};
use tokio::{io::AsyncReadExt, net::lookup_host, task::JoinHandle};

mod candidates;

#[derive(Clone)]
pub struct ClientConfig {
    server: String,
    port: u16,
    server_name: String,
    password: http::HeaderValue,
    receive_bytes_per_second: u64,
    transmit_bytes_per_second: u64,
    bbr_profile: crate::BbrProfile,
    config: quinn::ClientConfig,
    receive_window: Option<u32>,
    stream_receive_window: u32,
    #[cfg(test)]
    pub(crate) disable_gso: bool,
    #[cfg(target_os = "linux")]
    receive_buffer: Option<usize>,
    #[cfg(any(target_os = "linux", windows))]
    upload_group: Option<crate::UploadGroup>,
}

fn auth_builder() -> h3::client::Builder {
    let mut builder = h3::client::builder();
    // HY2 sends one bodyless HTTP/3 request. A peer can respond and
    // stop reading immediately after HEADERS. Do not write an optional
    // reserved frame in finish() after that point. TLS is unchanged.
    builder.max_field_section_size(16_384).send_grease(false);
    builder
}

impl ClientConfig {
    pub fn new(
        server: String,
        port: u16,
        server_name: String,
        password: String,
        ca_pem: Option<String>,
    ) -> io::Result<Self> {
        if server.is_empty() || port == 0 {
            return Err(invalid("invalid Hysteria2 server"));
        }
        let server_name = if server_name.is_empty() {
            server.clone()
        } else {
            server_name
        };
        ServerName::try_from(server_name.as_str())
            .map_err(|_| invalid("invalid TLS server name"))?;
        if !valid_password(&password) {
            return Err(invalid("invalid Hysteria2 password"));
        }
        let mut password = http::HeaderValue::from_str(&password)
            .map_err(|_| invalid("invalid Hysteria2 password"))?;
        password.set_sensitive(true);
        let mut roots = RootCertStore::empty();
        if let Some(pem) = ca_pem {
            for cert in CertificateDer::pem_slice_iter(pem.as_bytes()) {
                roots
                    .add(cert.map_err(|_| invalid("invalid CA PEM"))?)
                    .map_err(|_| invalid("invalid CA certificate"))?;
            }
            if roots.is_empty() {
                return Err(invalid("no CA certificate in PEM"));
            }
        } else {
            roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        }
        let mut tls = rustls::ClientConfig::builder_with_provider(crate::crypto_provider())
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(io::Error::other)?
            .with_root_certificates(roots)
            .with_no_client_auth();
        tls.alpn_protocols = vec![b"h3".to_vec()];
        let config = quinn::ClientConfig::new(Arc::new(
            QuicClientConfig::try_from(tls).map_err(io::Error::other)?,
        ));
        Ok(Self {
            server,
            port,
            server_name,
            password,
            receive_bytes_per_second: 0,
            transmit_bytes_per_second: 0,
            bbr_profile: Default::default(),
            config,
            receive_window: None,
            stream_receive_window: crate::STREAM_RECEIVE_WINDOW,
            #[cfg(test)]
            disable_gso: false,
            #[cfg(target_os = "linux")]
            receive_buffer: None,
            #[cfg(any(target_os = "linux", windows))]
            upload_group: None,
        })
    }

    /// Advertise this much receive credit per QUIC stream at the handshake.
    /// All streams remain subject to the connection-wide receive window.
    pub fn with_quic_stream_receive_window(mut self, bytes: u32) -> io::Result<Self> {
        self.stream_receive_window = crate::receive_credit(bytes)?;
        Ok(self)
    }

    /// Limit connection-wide QUIC receive credit for a known slow reader.
    /// This does not change the UDP socket, sender or congestion controller.
    pub fn with_quic_receive_window(mut self, bytes: u32) -> io::Result<Self> {
        self.receive_window = Some(crate::receive_credit(bytes)?);
        Ok(self)
    }

    /// Request SO_RCVBUF in bytes on each new Linux UDP socket. The OS may
    /// clamp the request. Omit this option to preserve the caller's tuning.
    #[cfg(target_os = "linux")]
    pub fn with_udp_receive_buffer_size(mut self, bytes: usize) -> io::Result<Self> {
        crate::socket_buffer::validate(bytes)?;
        self.receive_buffer = Some(bytes);
        Ok(self)
    }

    /// Share the local upload budget with other outbounds in the same engine.
    #[cfg(any(target_os = "linux", windows))]
    pub fn with_upload_group(mut self, group: crate::UploadGroup) -> Self {
        self.upload_group = Some(group);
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

    /// Announce the requested download rate to the server. Zero requests adaptive congestion control.
    pub fn with_down_mbps(mut self, down_mbps: u64) -> io::Result<Self> {
        self.receive_bytes_per_second = crate::congestion::bytes_per_second(down_mbps)?;
        Ok(self)
    }

    /// Maximum fixed-rate upload in negotiated Brutal mode. Zero selects adaptive transmission.
    pub fn with_up_mbps(mut self, up_mbps: u64) -> io::Result<Self> {
        self.transmit_bytes_per_second = crate::congestion::bytes_per_second(up_mbps)?;
        Ok(self)
    }

    pub async fn connect(&self) -> io::Result<Client> {
        let until = tokio::time::Instant::now() + crate::DEADLINE;
        deadline("client.connect", async {
            let peers = lookup_host((self.server.as_str(), self.port)).await?;
            let (client, _, ()) = self
                .connect_candidates_until(peers.map(|addr| (addr, ())), until, |peer, _| {
                    let local = if peer.is_ipv4() {
                        IpAddr::V4(Ipv4Addr::UNSPECIFIED)
                    } else {
                        IpAddr::V6(Ipv6Addr::UNSPECIFIED)
                    };
                    let socket = std::net::UdpSocket::bind((local, 0))?;
                    socket.set_nonblocking(true)?;
                    Ok(socket)
                })
                .await?;
            Ok(client)
        })
        .await
    }

    /// Authenticate against resolved addresses in preference order. A second attempt
    /// starts within 250 ms if the first is silent. The socket factory runs only for
    /// attempted addresses; its context identifies the actual winning protected path.
    pub async fn connect_candidates<T, F>(
        &self,
        candidates: impl IntoIterator<Item = (SocketAddr, T)>,
        prepare: F,
    ) -> io::Result<(Client, SocketAddr, T)>
    where
        F: Fn(SocketAddr, &T) -> io::Result<std::net::UdpSocket>,
    {
        self.connect_candidates_until(
            candidates,
            tokio::time::Instant::now() + crate::DEADLINE,
            prepare,
        )
        .await
    }

    /// Reuse the calling dialer's deadline, including time spent resolving
    /// the endpoint and preparing its routes. Never extend the QUIC timeout.
    pub async fn connect_candidates_until<T, F>(
        &self,
        candidates: impl IntoIterator<Item = (SocketAddr, T)>,
        until: tokio::time::Instant,
        prepare: F,
    ) -> io::Result<(Client, SocketAddr, T)>
    where
        F: Fn(SocketAddr, &T) -> io::Result<std::net::UdpSocket>,
    {
        let until = until.min(tokio::time::Instant::now() + crate::DEADLINE);
        candidates::race(candidates, until, |peer, path| {
            let socket = prepare(peer, &path);
            async move {
                let client = self.connect_on(peer, socket?).await?;
                Ok((client, peer, path))
            }
        })
        .await
    }

    /// Use a socket already bound by an embedding application's network policy.
    pub async fn connect_on(
        &self,
        peer: SocketAddr,
        socket: std::net::UdpSocket,
    ) -> io::Result<Client> {
        #[cfg(target_os = "linux")]
        if let Some(bytes) = self.receive_buffer {
            let sock = socket2::SockRef::from(&socket);
            crate::socket_buffer::configure(
                0,
                "client-rx",
                Some(bytes),
                || sock.recv_buffer_size(),
                |n| sock.set_recv_buffer_size(n),
            );
        }
        let endpoint = Endpoint::new(
            Default::default(),
            None,
            socket,
            Arc::new(quinn::TokioRuntime),
        )?;
        if peer.ip().is_loopback()
            && tracing::enabled!(tracing::Level::DEBUG)
            && let Ok(local) = endpoint.local_addr()
        {
            tracing::debug!(udp_id = local.port(), "loopback setup");
        }
        deadline("client.quic_auth", self.connect_endpoint(peer, endpoint)).await
    }

    async fn connect_endpoint(&self, peer: SocketAddr, endpoint: Endpoint) -> io::Result<Client> {
        let rate_switch = Arc::new(crate::congestion::Rate::for_upload(
            self.bbr_profile,
            self.transmit_bytes_per_second,
        ));
        let mut quic_config = self.config.clone();
        let mut transport = transport(rate_switch.clone(), self.stream_receive_window);
        #[cfg(test)]
        if self.disable_gso {
            transport.enable_segmentation_offload(false);
        }
        if let Some(bytes) = self.receive_window {
            // Advertise the smaller MAX_DATA at the handshake. Shrinking
            // after authentication cannot revoke credit already granted.
            transport.receive_window(bytes.into());
        }
        #[cfg(any(target_os = "linux", windows))]
        if self.transmit_bytes_per_second == 0 {
            // Request fewer ACK frames on bulk uploads when the peer negotiated
            // ACK_FREQUENCY. Keep delayed ACKs short for interactive traffic.
            let mut ack = quinn::AckFrequencyConfig::default();
            ack.ack_eliciting_threshold(3u32.into())
                .max_ack_delay(Some(std::time::Duration::from_millis(2)));
            transport.ack_frequency_config(Some(ack));
        }
        // Keep quiet, live TCP streams usable and bound detection of a peer
        // which vanished without sending a QUIC CONNECTION_CLOSE.
        transport.keep_alive_interval(Some(std::time::Duration::from_secs(2)));
        transport.max_idle_timeout(Some(quinn::VarInt::from_u32(8_000).into()));
        quic_config.transport_config(Arc::new(transport));
        let connecting = endpoint
            .connect_with(quic_config, peer, &self.server_name)
            .map_err(io::Error::other)?;
        let conn = stage("client.quic_tls", connecting)
            .await
            .map_err(|error| {
                if matches!(error, quinn::ConnectionError::TimedOut) {
                    expired("client.quic_idle");
                }
                io::Error::other(error)
            })?;
        let (mut driver, sender, udp, rate, turns) = stage("client.auth", async {
            let (driver, mut sender) = auth_builder()
                .build::<_, _, Bytes>(h3_quinn::Connection::new(conn.clone()))
                .await
                .map_err(io::Error::other)?;
            let req = http::Request::post("https://hysteria/auth")
                .header("hysteria-auth", self.password.clone())
                .header("hysteria-cc-rx", self.receive_bytes_per_second)
                .body(())
                .map_err(|_| invalid("invalid auth request"))?;
            let mut request = sender.send_request(req).await.map_err(io::Error::other)?;
            request.finish().await.map_err(io::Error::other)?;
            let resp = request.recv_response().await.map_err(io::Error::other)?;
            if resp.status().as_u16() != 233 {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "Hysteria2 authentication rejected",
                ));
            }
            let (udp, rate) = wire::response_limits(resp.headers(), self.transmit_bytes_per_second);
            let turns = wire::supports_stream_turns(resp.headers());
            Ok::<_, io::Error>((driver, sender, udp, rate, turns))
        })
        .await?;
        rate_switch.set(rate);
        rate_switch.select_stream_turns(turns && conn.stats().path.can_segment_udp);
        let router = Router::new(conn.clone(), false);
        let datagrams = udp.then(|| {
            tokio::spawn(router.clone().run(
                #[cfg(feature = "server")]
                None,
            ))
        });
        let congestion = rate_switch.control();
        #[cfg(any(target_os = "linux", windows))]
        let upload = crate::send_window::Upload::new(&conn, congestion);
        #[cfg(any(target_os = "linux", windows))]
        let monitor = upload.clone();
        let h3 = tokio::spawn(async move {
            let _sender = sender;
            #[cfg(any(target_os = "linux", windows))]
            if let Some(window) = monitor {
                crate::send_window::drive(driver.wait_idle(), window.monitor()).await;
                return;
            }
            driver.wait_idle().await;
        });
        Ok(Client {
            lifetime: Arc::new(Lifetime {
                streams: AtomicUsize::new(0),
                #[cfg(windows)]
                long_upload: crate::windows_timer::eligible(conn.min_rtt(), congestion),
                conn,
                _endpoint: endpoint,
                #[cfg(any(target_os = "linux", windows))]
                upload,
                #[cfg(any(target_os = "linux", windows))]
                upload_group: self.upload_group.clone(),
                h3,
                datagrams,
            }),
            router,
            congestion,
            udp,
        })
    }
}

pub(crate) struct Lifetime {
    streams: AtomicUsize,
    #[cfg(windows)]
    pub(super) long_upload: bool,
    conn: Connection,
    _endpoint: Endpoint,
    #[cfg(any(target_os = "linux", windows))]
    pub(super) upload: Option<Arc<crate::send_window::Upload>>,
    #[cfg(any(target_os = "linux", windows))]
    upload_group: Option<crate::UploadGroup>,
    h3: JoinHandle<()>,
    datagrams: Option<JoinHandle<()>>,
}

impl Drop for Lifetime {
    fn drop(&mut self) {
        self.conn.close(0x100u32.into(), b"");
        self.h3.abort();
        if let Some(task) = &self.datagrams {
            task.abort();
        }
    }
}

// A reservation counts from the moment QUIC grants the stream, including
// the request and authentication response. Cancellation drops it as well.
pub(crate) struct TcpLease(Arc<Lifetime>);

impl TcpLease {
    fn new(client: &Client) -> Self {
        client.lifetime.streams.fetch_add(1, Ordering::Relaxed);
        Self(client.lifetime.clone())
    }
}

impl std::ops::Deref for TcpLease {
    type Target = Lifetime;
    fn deref(&self) -> &Lifetime {
        &self.0
    }
}

impl Drop for TcpLease {
    fn drop(&mut self) {
        self.0.streams.fetch_sub(1, Ordering::Relaxed);
    }
}

#[derive(Clone)]
pub struct Client {
    lifetime: Arc<Lifetime>,
    router: Arc<Router>,
    udp: bool,
    congestion: crate::CongestionControl,
}

impl Client {
    /// Authenticated connection's negotiated upload controller.
    pub fn congestion_control(&self) -> crate::CongestionControl {
        self.congestion
    }

    pub fn is_closed(&self) -> bool {
        self.lifetime.conn.close_reason().is_some()
    }

    pub async fn open_tcp(&self, destination: &str) -> io::Result<Stream> {
        Self::open_tcp_on_any(std::slice::from_ref(self), destination, false).await
    }

    /// Send the TCP request on an already authenticated connection and defer
    /// confirmation to the first read. A write may succeed before the server
    /// rejects the destination. Never retry caller data on another connection.
    pub async fn open_tcp_fast(&self, destination: &str) -> io::Result<Stream> {
        Self::open_tcp_on_any(std::slice::from_ref(self), destination, true).await
    }

    /// Includes pending destination confirmations, excludes UDP and HTTP/3.
    pub fn active_tcp_streams(&self) -> usize {
        self.lifetime.streams.load(Ordering::Relaxed)
    }

    /// Open a single request on one of the given authenticated connections.
    /// Input order breaks ties. A connection without peer credit cannot block
    /// another one. Only the winning QUIC stream gets a request or any data.
    pub async fn open_tcp_on_any(
        clients: &[Client],
        destination: &str,
        fast_open: bool,
    ) -> io::Result<Stream> {
        wire::address(destination)?;
        Self::reserve_tcp_on_any(clients)
            .await?
            .send_request(destination, fast_open)
            .await
    }

    /// True only when this is the last client handle and no TCP lease,
    /// UDP association or other caller still owns the transport.
    pub fn is_unused(&self) -> bool {
        Arc::strong_count(&self.lifetime) == 1
    }

    /// Reserve exactly one bidirectional stream before sending a request.
    /// The caller can race this operation against an optional connection
    /// handshake without risking a replay of destination data.
    pub async fn reserve_tcp_on_any(clients: &[Client]) -> io::Result<TcpReservation> {
        let expires = tokio::time::Instant::now() + crate::DEADLINE;
        let (client, (send, recv)) = deadline(
            "client.stream_credit",
            stage("client.open_bi", Self::reserve_stream(clients)),
        )
        .await?;
        Ok(TcpReservation {
            send,
            recv,
            lease: TcpLease::new(client),
            expires,
        })
    }

    async fn reserve_stream(
        clients: &[Self],
    ) -> io::Result<(&Self, (quinn::SendStream, quinn::RecvStream))> {
        if let [client] = clients {
            let streams = client
                .lifetime
                .conn
                .open_bi()
                .await
                .map_err(io::Error::other)?;
            return Ok((client, streams));
        }
        // In the usual case no waiter list is allocated. A Pending open_bi
        // does not reserve a stream ID. If all connections lack credit, poll
        // them again with registered wakers to cover racing MAX_STREAMS.
        for client in clients {
            if let Some(Ok(streams)) = client.lifetime.conn.open_bi().now_or_never() {
                return Ok((client, streams));
            }
        }
        let mut pending = clients
            .iter()
            .map(|client| async move { (client, client.lifetime.conn.open_bi().await) })
            .collect::<FuturesUnordered<_>>();
        let mut error = invalid("no Hysteria2 connection available");
        while let Some((client, result)) = pending.next().await {
            match result {
                Ok(streams) => return Ok((client, streams)),
                Err(e) => error = io::Error::other(e),
            }
        }
        Err(error)
    }

    pub fn open_udp(&self) -> io::Result<UdpSession> {
        if !self.udp {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "Hysteria2 peer disabled UDP",
            ));
        }
        self.router.open(self.lifetime.clone())
    }
}

/// A single QUIC stream with peer credit. No request has been written.
pub struct TcpReservation {
    send: quinn::SendStream,
    recv: quinn::RecvStream,
    lease: TcpLease,
    expires: tokio::time::Instant,
}

impl TcpReservation {
    /// Consume this reservation for a single destination, retaining the
    /// confirmation deadline set when stream selection started.
    pub async fn open(self, destination: &str, fast_open: bool) -> io::Result<Stream> {
        wire::address(destination)?;
        self.send_request(destination, fast_open).await
    }

    async fn send_request(self, destination: &str, fast_open: bool) -> io::Result<Stream> {
        let Self {
            mut send,
            mut recv,
            lease,
            expires,
        } = self;
        if tokio::time::Instant::now() >= expires {
            expired("client.reservation");
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "Hysteria2 handshake deadline",
            ));
        }
        tokio::time::timeout_at(expires, async move {
            #[cfg(any(target_os = "linux", windows))]
            if let Some(window) = &lease.upload {
                window.opened(&send);
            }
            let mut header = Vec::new();
            wire::put_number(0x401, &mut header);
            wire::put_number(destination.len(), &mut header);
            header.extend_from_slice(destination.as_bytes());
            header.push(0);
            stage("client.header", send.write_all(&header))
                .await
                .map_err(io::Error::other)?;
            let confirmation = stage("client.confirm", async move {
                let status = recv.read_u8().await?;
                wire::field(&mut recv, 2048).await?;
                wire::field(&mut recv, 4096).await?;
                if status != 0 {
                    return Err(io::Error::new(
                        io::ErrorKind::ConnectionRefused,
                        "Hysteria2 destination rejected",
                    ));
                }
                Ok(recv)
            });
            let recv = if fast_open {
                crate::Receive::Opening {
                    blocked: None,
                    confirmation: Box::pin(async move {
                        tokio::time::timeout_at(expires, confirmation)
                            .await
                            .map_err(|_| {
                                expired("client.fast_confirm");
                                io::Error::new(
                                    io::ErrorKind::TimedOut,
                                    "Hysteria2 TCP confirmation deadline",
                                )
                            })?
                    }),
                }
            } else {
                crate::Receive::Ready(confirmation.await?)
            };
            Ok(Stream {
                send,
                recv,
                #[cfg(any(target_os = "linux", windows))]
                credit: lease.upload_group.as_ref().map(|g| g.0.writer()),
                #[cfg(not(any(target_os = "linux", windows)))]
                credit: None,
                _client: Some(lease),
                #[cfg(all(feature = "server", target_os = "linux"))]
                inbound_streams: None,
            })
        })
        .await
        .map_err(|_| {
            expired("client.request");
            io::Error::new(io::ErrorKind::TimedOut, "Hysteria2 handshake deadline")
        })?
    }
}

#[cfg(all(feature = "server", any(target_os = "linux", windows)))]
#[tokio::test]
async fn fast_open_timeout_wakes_transport_writer_without_group() -> io::Result<()> {
    transport_timeout(false).await
}

#[cfg(all(feature = "server", any(target_os = "linux", windows)))]
#[tokio::test]
async fn fast_open_timeout_wakes_transport_writer_with_group() -> io::Result<()> {
    transport_timeout(true).await
}

#[cfg(all(test, feature = "server", any(target_os = "linux", windows)))]
async fn transport_timeout(grouped: bool) -> io::Result<()> {
    use std::{
        pin::Pin,
        task::{Context, Poll, Wake, Waker},
        time::Duration,
    };
    use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf};

    #[derive(Default)]
    struct Counter(AtomicUsize);
    impl Wake for Counter {
        fn wake(self: Arc<Self>) {
            self.0.fetch_add(1, Ordering::Relaxed);
        }
    }

    const WINDOW: u32 = 256 * 1024;
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()]).unwrap();
    let pem = cert.cert.pem();
    let auth = fastrand::u64(..).to_string();
    let server = crate::Server::bind(
        ([127, 0, 0, 1], 0).into(),
        crate::ServerConfig::new(&pem, &cert.signing_key.serialize_pem(), vec![auth.clone()])?
            .with_quic_stream_receive_window(WINDOW)?,
    )?;
    let config = ClientConfig::new(
        "127.0.0.1".into(),
        server.local_addr()?.port(),
        "localhost".into(),
        auth,
        Some(pem),
    )?;

    {
        let mut config = config;
        if grouped {
            config = config.with_upload_group(crate::UploadGroup::default());
        }
        let client = config.connect().await?;
        let mut slot = Client::reserve_tcp_on_any(std::slice::from_ref(&client)).await?;
        // Expire only this reservation. The QUIC idle timer stays well in the future.
        slot.expires = tokio::time::Instant::now() + Duration::from_secs(2);
        let mut local = slot.send_request("127.0.0.1:8080", true).await?;
        let crate::Request::Tcp(request) = server.accept().await? else {
            panic!("expected TCP");
        };
        // Keep the request alive without accepting it, sending STOP_SENDING or
        // consuming the queued payload. Arm the reader separately from the writer.
        tokio::time::pause();
        let mut read = Context::from_waker(Waker::noop());
        let mut byte = [0];
        let mut buf = ReadBuf::new(&mut byte);
        assert!(
            Pin::new(&mut local)
                .poll_read(&mut read, &mut buf)
                .is_pending()
        );
        let mut chunk = Bytes::from(vec![7; WINDOW as usize + 64]);
        while let Poll::Ready(result) = local.poll_write_chunk(&mut read, &mut chunk) {
            assert_ne!(result?, 0);
        }
        assert!(!chunk.is_empty());
        assert_eq!(local.credit.is_some(), grouped);
        assert!(
            !local
                .credit
                .as_ref()
                .is_some_and(crate::credit::Writer::waiting_for_credit)
        );
        let blocked = Arc::new(Counter::default());
        let writer = Waker::from(blocked.clone());
        let mut write = Context::from_waker(&writer);
        let poll = if grouped {
            local.poll_write_chunk(&mut write, &mut chunk)
        } else {
            Pin::new(&mut local).poll_write(&mut write, &chunk)
        };
        assert!(poll.is_pending());
        tokio::time::advance(Duration::from_secs(3)).await;
        assert!(!client.is_closed());
        assert!(futures_util::poll!(Box::pin(local.send.stopped())).is_pending());
        // No driver can run between the timeout and the wake check.
        blocked.0.store(0, Ordering::Relaxed);
        let Poll::Ready(Err(error)) = Pin::new(&mut local).poll_read(&mut read, &mut buf) else {
            panic!("expected local confirmation timeout");
        };
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
        assert_eq!(blocked.0.load(Ordering::Relaxed), 1, "grouped={grouped}");
        assert!(matches!(
            local.poll_write_chunk(&mut write, &mut chunk),
            Poll::Ready(Err(e)) if e.kind() == io::ErrorKind::ConnectionAborted
        ));
        assert_eq!(
            local.write(b"x").await.unwrap_err().kind(),
            io::ErrorKind::ConnectionAborted
        );
        assert_eq!(blocked.0.load(Ordering::Relaxed), 1);
        drop(request);
        tokio::time::resume();
    }
    Ok(())
}

#[cfg(feature = "server")]
#[tokio::test]
async fn stream_turns_follow_the_authenticated_peer_and_local_profile() -> io::Result<()> {
    use crate::BbrProfile::{Conservative, Standard};

    tokio::time::timeout(std::time::Duration::from_secs(8), async {
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()]).unwrap();
        let pem = cert.cert.pem();
        let auth = fastrand::u64(..).to_string();
        // Loopback uses the same runtime for both endpoints. Linux kernels
        // without UDP_SEGMENT must also pass the disabled-capability cases.
        let socket = std::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))?;
        let local_gso = quinn::Runtime::wrap_udp_socket(&quinn::TokioRuntime, socket)?
            .max_transmit_segments() > 1;
        let modes = [(Standard, false), (Standard, true), (Conservative, false)];
        for (server_profile, server_off) in modes {
            let mut config = crate::ServerConfig::new(
                &pem,
                &cert.signing_key.serialize_pem(),
                vec![auth.clone()],
            )?
            .with_bbr(server_profile);
            config.disable_gso = server_off;
            let server = crate::Server::bind(([127, 0, 0, 1], 0).into(), config)?;
            for (client_profile, client_off) in modes {
                let mut config = ClientConfig::new(
                    "127.0.0.1".into(),
                    server.local_addr()?.port(),
                    "localhost".into(),
                    auth.clone(),
                    Some(pem.clone()),
                )?
                .with_bbr(client_profile);
                config.disable_gso = client_off;
                let client = config.connect().await?;
                let expected = if cfg!(target_os = "linux")
                    && local_gso
                    && !server_off
                    && !client_off
                    && server_profile == Standard
                    && client_profile == Standard
                {
                    12
                } else {
                    1
                };
                assert_eq!(
                    client.lifetime.conn.congestion_state().max_stream_turn(),
                    expected,
                    "server={server_profile:?} off={server_off}, client={client_profile:?} off={client_off}"
                );
            }
            server.shutdown().await;
        }
        Ok::<_, io::Error>(())
    })
    .await?
}

#[cfg(feature = "server")]
#[tokio::test]
async fn auth_response_does_not_stop_a_late_request_fin() -> io::Result<()> {
    tokio::time::timeout(std::time::Duration::from_secs(3), async {
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()]).unwrap();
        let addr = SocketAddr::from(([127, 0, 0, 1], 0));
        let cfg = crate::ServerConfig::new(
            &cert.cert.pem(),
            &cert.signing_key.serialize_pem(),
            vec!["fixture".into()],
        )?;
        let server = crate::Server::bind(addr, cfg)?;
        let remote = server.local_addr()?;
        let client = ClientConfig::new(
            "127.0.0.1".into(),
            remote.port(),
            "localhost".into(),
            "fixture".into(),
            Some(cert.cert.pem()),
        )?;
        let ep = Endpoint::client(addr)?;
        let conn = ep
            .connect_with(client.config, remote, "localhost")
            .map_err(io::Error::other)?
            .await
            .map_err(io::Error::other)?;
        let (_h3, mut sender) = h3::client::builder()
            .send_grease(true)
            .build::<_, _, Bytes>(h3_quinn::Connection::new(conn.clone()))
            .await
            .map_err(io::Error::other)?;
        let auth = http::Request::post("https://hysteria/auth")
            .header("hysteria-auth", client.password)
            .header("hysteria-cc-rx", 0)
            .body(())
            .unwrap();
        let mut request = sender.send_request(auth).await.map_err(io::Error::other)?;
        // Force the server to send the response before the request's
        // final optional H3 frame. This ordering also occurs on loopback.
        let response = request.recv_response().await.map_err(io::Error::other)?;
        assert_eq!(response.status().as_u16(), 233);
        let (mut send, _recv) = conn.open_bi().await.map_err(io::Error::other)?;
        let destination = b"127.0.0.1:8001";
        let mut header = Vec::new();
        wire::put_number(0x401, &mut header);
        wire::put_number(destination.len(), &mut header);
        header.extend_from_slice(destination);
        header.push(0);
        send.write_all(&header).await.map_err(io::Error::other)?;
        let crate::Request::Tcp(tcp) = server.accept().await? else {
            panic!("expected a TCP request")
        };
        assert_eq!(tcp.destination(), "127.0.0.1:8001");
        request.finish().await.map_err(io::Error::other)?;
        tcp.reject().await?;
        server.shutdown().await;
        Ok::<_, io::Error>(())
    })
    .await?
}

#[cfg(feature = "server")]
#[tokio::test]
async fn bodyless_auth_does_not_write_optional_data_after_headers() -> io::Result<()> {
    tokio::time::timeout(std::time::Duration::from_secs(3), async {
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()]).unwrap();
        let addr = SocketAddr::from(([127, 0, 0, 1], 0));
        let mut roots = rustls::RootCertStore::empty();
        roots.add(cert.cert.der().clone()).unwrap();
        let cfg = quinn::ServerConfig::with_single_cert(
            vec![cert.cert.der().clone()],
            rustls::pki_types::PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der()).into(),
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
        let (_h3, mut sender) = auth_builder()
            .build::<_, _, Bytes>(h3_quinn::Connection::new(local.unwrap()))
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
        // A legacy peer releases its request reader immediately after HEADERS.
        let remote = remote.unwrap();
        let (_send, mut recv) = remote.accept_bi().await.map_err(io::Error::other)?;
        assert!(
            recv.read_chunk(1024, true)
                .await
                .map_err(io::Error::other)?
                .is_some()
        );
        recv.stop(0u32.into()).unwrap();
        let stopped = std::future::poll_fn(|cx| req.poll_stopped(cx)).await;
        assert!(stopped.is_err());
        req.finish().await.map_err(io::Error::other)?;
        Ok::<_, io::Error>(())
    })
    .await?
}

#[cfg(feature = "server")]
#[tokio::test]
async fn datagram_batch_order_bound_cancel_wake_and_close() -> io::Result<()> {
    tokio::time::timeout(std::time::Duration::from_secs(3), async {
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()]).unwrap();
        let addr = SocketAddr::from(([127, 0, 0, 1], 0));
        let mut roots = rustls::RootCertStore::empty();
        roots.add(cert.cert.der().clone()).unwrap();
        let cfg = quinn::ServerConfig::with_single_cert(
            vec![cert.cert.der().clone()],
            rustls::pki_types::PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der()).into(),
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
        let rx = local.unwrap();
        let tx = remote.unwrap();
        let mut batch = Vec::new();
        // Dropping a pending request must not consume the next notification.
        {
            let waiting = rx.read_datagrams(&mut batch, 32);
            tokio::pin!(waiting);
            assert!(futures_util::poll!(waiting).is_pending());
        }
        let (res, ()) = tokio::join!(rx.read_datagrams(&mut batch, 32), async {
            tokio::task::yield_now().await;
            tx.send_datagram(bytes::Bytes::from_static(b"awake")).unwrap();
        });
        assert_eq!(res.unwrap(), 1);
        assert_eq!(batch[0], &b"awake"[..]);
        assert_eq!(rx.read_datagrams(&mut batch, 0).await.unwrap(), 0);

        for size in [160usize, 1200] {
            for width in [1, 4, 8, 16] {
                let expected = rx.stats().frame_rx.datagram + 32;
                for n in 0..32u8 {
                    tx.send_datagram_wait(bytes::Bytes::from(vec![n; size])).await.unwrap();
                }
                while rx.stats().frame_rx.datagram < expected {
                    tokio::task::yield_now().await;
                }
                for start in (0..32).step_by(width) {
                    batch.clear();
                    if width == 1 {
                        batch.push(rx.read_datagram().await.unwrap());
                    } else {
                        assert_eq!(rx.read_datagrams(&mut batch, width).await.unwrap(), width);
                    }
                    assert_eq!(batch.len(), width);
                    for (i, b) in batch.iter().enumerate() {
                        assert_eq!((b[0], b.len()), ((start + i) as u8, size));
                    }
                }
            }
        }

        let expected = rx.stats().frame_rx.datagram + 20;
        for n in 0..20u8 {
            tx.send_datagram_wait(bytes::Bytes::from(vec![n])).await.unwrap();
        }
        while rx.stats().frame_rx.datagram < expected {
            tokio::task::yield_now().await;
        }
        rx.close(0u32.into(), b"done");
        batch.clear();
        assert_eq!(rx.read_datagrams(&mut batch, 32).await.unwrap(), 16);
        assert_eq!(batch[15][0], 15);
        batch.clear();
        assert_eq!(rx.read_datagrams(&mut batch, 32).await.unwrap(), 4);
        assert_eq!(batch[0][0], 16);
        assert_eq!(batch[3][0], 19);
        assert!(rx.read_datagrams(&mut batch, 32).await.is_err());
        Ok::<_, io::Error>(())
    })
    .await?
}
