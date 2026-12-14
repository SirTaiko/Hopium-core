use crate::{Stream, UdpSession, deadline, invalid, transport, udp::Router, valid_password, wire};
use bytes::Bytes;
use futures_util::{StreamExt, stream::FuturesUnordered};
use quinn::{Connection, Endpoint, crypto::rustls::QuicClientConfig};
use rustls::{
    RootCertStore,
    pki_types::{CertificateDer, ServerName, pem::PemObject},
};
use std::{
    collections::HashSet,
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::Arc,
};
use tokio::{io::AsyncReadExt, net::lookup_host, task::JoinHandle};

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
        })
    }

    /// Select the adaptive sender used when the Hysteria bandwidth negotiation chooses BBR.
    pub fn with_bbr_profile(mut self, name: &str) -> io::Result<Self> {
        self.bbr_profile = crate::BbrProfile::parse(name)?;
        Ok(self)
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
        deadline(async {
            let peers = lookup_host((self.server.as_str(), self.port)).await?;
            let (client, _, ()) = self
                .connect_candidates(peers.map(|addr| (addr, ())), |peer, _| {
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
    /// starts after 250 ms if the first is silent. The socket factory runs only for
    /// attempted addresses; its context identifies the actual winning protected path.
    pub async fn connect_candidates<T, F>(
        &self,
        candidates: impl IntoIterator<Item = (SocketAddr, T)>,
        prepare: F,
    ) -> io::Result<(Client, SocketAddr, T)>
    where
        F: Fn(SocketAddr, &T) -> io::Result<std::net::UdpSocket>,
    {
        let dial = async {
            let mut seen = HashSet::new();
            let mut peers = candidates
                .into_iter()
                .filter(|(peer, _)| seen.insert(*peer))
                .peekable();
            let attempt = |(peer, context)| {
                let socket = prepare(peer, &context);
                async move {
                    let client = self.connect_on(peer, socket?).await?;
                    Ok::<_, io::Error>((client, peer, context))
                }
            };
            let mut pending = FuturesUnordered::new();
            let delay = std::time::Duration::from_millis(250);
            let mut next = tokio::time::Instant::now();
            let mut last = invalid("no reachable QUIC endpoint");
            loop {
                if pending.is_empty() {
                    let Some(peer) = peers.next() else {
                        return Err(last);
                    };
                    pending.push(attempt(peer));
                    next = tokio::time::Instant::now() + delay;
                }
                tokio::select! {
                    Some(result) = pending.next() => match result {
                        Ok(connected) => return Ok(connected),
                        Err(e) if e.kind() == io::ErrorKind::PermissionDenied => return Err(e),
                        Err(e) => last = e,
                    },
                    _ = tokio::time::sleep_until(next), if pending.len() < 2 && peers.peek().is_some() => {
                        if let Some(peer) = peers.next() { pending.push(attempt(peer)); }
                        next = tokio::time::Instant::now() + delay;
                    }
                }
            }
        };
        deadline(dial).await
    }

    /// Use a socket already bound by an embedding application's network policy.
    pub async fn connect_on(
        &self,
        peer: SocketAddr,
        socket: std::net::UdpSocket,
    ) -> io::Result<Client> {
        let endpoint = Endpoint::new(
            Default::default(),
            None,
            socket,
            Arc::new(quinn::TokioRuntime),
        )?;
        deadline(self.connect_endpoint(peer, endpoint)).await
    }

    async fn connect_endpoint(&self, peer: SocketAddr, endpoint: Endpoint) -> io::Result<Client> {
        let rate_switch = Arc::new(crate::congestion::Rate::for_upload(
            self.bbr_profile,
            self.transmit_bytes_per_second,
        ));
        let mut quic_config = self.config.clone();
        let mut transport = transport(rate_switch.clone());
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
        let conn = endpoint
            .connect_with(quic_config, peer, &self.server_name)
            .map_err(io::Error::other)?
            .await
            .map_err(io::Error::other)?;
        let (mut driver, mut sender) = h3::client::builder()
            .max_field_section_size(16_384)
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
        let udp = match resp.headers().get("hysteria-udp").map(|v| v.as_bytes()) {
            Some(b"true") => true,
            Some(b"false") => false,
            _ => return Err(invalid("invalid Hysteria2 UDP negotiation")),
        };
        let rate = resp
            .headers()
            .get("hysteria-cc-rx")
            .and_then(|v| v.to_str().ok())
            .ok_or_else(|| invalid("missing Hysteria2 rate"))?;
        if rate == "auto" {
            rate_switch.set(0);
        } else {
            let remote = rate
                .parse::<u64>()
                .map_err(|_| invalid("invalid Hysteria2 rate"))?;
            let local = self.transmit_bytes_per_second;
            rate_switch.set(if remote == 0 {
                local
            } else {
                local.min(remote)
            });
        }
        let router = Router::new(conn.clone());
        let datagrams = udp.then(|| {
            tokio::spawn(router.clone().run(
                #[cfg(feature = "server")]
                None,
            ))
        });
        let congestion = rate_switch.control();
        #[cfg(target_os = "linux")]
        let upload = crate::send_window::Upload::new(&conn, congestion);
        #[cfg(target_os = "linux")]
        let monitor = upload.clone();
        let h3 = tokio::spawn(async move {
            let _sender = sender;
            #[cfg(target_os = "linux")]
            if let Some(window) = monitor {
                crate::send_window::drive(driver.wait_idle(), window.monitor()).await;
                return;
            }
            driver.wait_idle().await;
        });
        Ok(Client {
            lifetime: Arc::new(Lifetime {
                #[cfg(windows)]
                long_upload: crate::windows_timer::eligible(conn.min_rtt(), congestion),
                conn,
                _endpoint: endpoint,
                #[cfg(target_os = "linux")]
                upload,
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
    #[cfg(windows)]
    pub(super) long_upload: bool,
    conn: Connection,
    _endpoint: Endpoint,
    #[cfg(target_os = "linux")]
    upload: Option<Arc<crate::send_window::Upload>>,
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
        self.open_stream(destination, false).await
    }

    /// Send the TCP request on an already authenticated connection and defer
    /// confirmation to the first read. A write may succeed before the server
    /// rejects the destination. Never retry caller data on another connection.
    pub async fn open_tcp_fast(&self, destination: &str) -> io::Result<Stream> {
        self.open_stream(destination, true).await
    }

    async fn open_stream(&self, destination: &str, fast_open: bool) -> io::Result<Stream> {
        wire::address(destination)?;
        deadline(async {
            let expires = tokio::time::Instant::now() + crate::DEADLINE;
            let (mut send, mut recv) = self
                .lifetime
                .conn
                .open_bi()
                .await
                .map_err(io::Error::other)?;
            #[cfg(target_os = "linux")]
            if let Some(window) = &self.lifetime.upload {
                window.opened(&send);
            }
            let mut header = Vec::new();
            wire::put_number(0x401, &mut header);
            wire::put_number(destination.len(), &mut header);
            header.extend_from_slice(destination.as_bytes());
            header.push(0);
            send.write_all(&header).await.map_err(io::Error::other)?;
            let confirmation = async move {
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
            };
            let recv = if fast_open {
                crate::Receive::Opening(Box::pin(async move {
                    tokio::time::timeout_at(expires, confirmation)
                        .await
                        .map_err(|_| {
                            io::Error::new(
                                io::ErrorKind::TimedOut,
                                "Hysteria2 TCP confirmation deadline",
                            )
                        })?
                }))
            } else {
                crate::Receive::Ready(confirmation.await?)
            };
            Ok(Stream {
                send,
                recv,
                _client: Some(self.lifetime.clone()),
            })
        })
        .await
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
