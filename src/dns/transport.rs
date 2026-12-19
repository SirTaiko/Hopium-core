use std::{
    collections::HashMap,
    io,
    net::SocketAddr,
    sync::{Arc, Mutex},
    time::Duration,
};

use bytes::Bytes;
use hickory_proto::op::Message;
use http_body_util::{BodyExt, Full, Limited};
use hyper::{
    Request,
    header::{ACCEPT, CONTENT_TYPE, HOST},
};
use hyper_util::rt::{TokioExecutor, TokioIo};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::time::{Instant, timeout, timeout_at};
use tokio_rustls::{
    TlsConnector,
    rustls::{
        self, RootCertStore,
        pki_types::{CertificateDer, pem::PemObject},
    },
};
use tokio_util::task::AbortOnDropHandle;

use super::{DnsDial, DnsTls, Server, Transport};
use crate::{engine::Stream, wire::invalid};

/// A hint per physical resolver. A LAN change or transport failure can make
/// the old hint wrong, so every request still has time to try both transports.
#[derive(Default)]
pub(super) struct PhysicalTransports(Mutex<HashMap<SocketAddr, Instant>>);

impl PhysicalTransports {
    fn prefers_tcp(&self, peer: SocketAddr, now: Instant) -> bool {
        self.0
            .lock()
            .unwrap()
            .get(&peer)
            .is_some_and(|&until| now < until)
    }

    fn record(&self, peer: SocketAddr, tcp: bool) {
        let mut entries = self.0.lock().unwrap();
        if tcp {
            if entries.len() >= 64
                && !entries.contains_key(&peer)
                && let Some(oldest) = entries
                    .iter()
                    .min_by_key(|(_, until)| *until)
                    .map(|(&peer, _)| peer)
            {
                entries.remove(&oldest);
            }
            entries.insert(peer, Instant::now() + Duration::from_secs(60));
        } else {
            entries.remove(&peer);
        }
    }
}

// Keep DNS on the standard rustls ring provider; the REALITY backend has its own verifier.
#[allow(deprecated)]
pub(super) fn provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}
impl DnsTls {
    pub(super) fn client(&self, https: bool) -> io::Result<TlsConnector> {
        let mut roots = RootCertStore::empty();
        if self.certificate.is_empty() {
            roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        } else {
            let pem = self.certificate.join("\n");
            for der in CertificateDer::pem_slice_iter(pem.as_bytes()) {
                roots
                    .add(der.map_err(|_| invalid("invalid DNS CA"))?)
                    .map_err(|_| invalid("invalid DNS CA"))?;
            }
            if roots.is_empty() {
                return Err(invalid("no certificates in DNS trust store"));
            }
        }
        let mut client = rustls::ClientConfig::builder_with_provider(provider())
            .with_safe_default_protocol_versions()
            .map_err(|_| invalid("TLS protocols unavailable"))?
            .with_root_certificates(roots)
            .with_no_client_auth();
        // Share validated trust anchors, never session state between DNS
        // exchanges or between two engines using the same configuration.
        client.resumption = rustls::client::Resumption::disabled();
        if https {
            client.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
        }
        Ok(TlsConnector::from(Arc::new(client)))
    }
}
pub(super) const EXCHANGE_TIMEOUT: Duration = Duration::from_secs(8);

fn set_query_id(packet: &mut [u8]) -> io::Result<u16> {
    let id = getrandom::u32().map_err(|_| io::Error::other("DNS query ID unavailable"))? as u16;
    packet[..2].copy_from_slice(&id.to_be_bytes());
    Ok(id)
}

impl super::Resolver {
    pub(super) async fn local_query(
        &self,
        request: &Message,
        dial: &impl DnsDial,
        packet: Vec<u8>,
    ) -> io::Result<Message> {
        let q = request
            .query()
            .ok_or_else(|| invalid("missing local DNS question"))?;
        let raw = !matches!(
            q.query_type(),
            hickory_proto::rr::RecordType::A | hickory_proto::rr::RecordType::AAAA
        );
        let Some(servers) = dial.physical_servers(&q.name().to_ascii(), raw).await? else {
            return local_addresses(request).await;
        };
        #[cfg(windows)]
        let transports = Some(&self.physical_transports);
        #[cfg(not(windows))]
        let transports = None;
        physical_query(request, packet, &servers, transports).await
    }
}

impl Server {
    pub(super) async fn exchange(
        &self,
        dial: &impl DnsDial,
        packet: &mut [u8],
        question: &hickory_proto::op::Query,
    ) -> io::Result<Message> {
        let deadline = Instant::now() + EXCHANGE_TIMEOUT;
        let id = set_query_id(packet)?;
        let packet = &*packet;
        let resolved;
        let addresses = if let Some(ip) = &self.ip {
            std::slice::from_ref(ip)
        } else {
            let reference = self
                .domain_resolver
                .as_ref()
                .ok_or_else(|| invalid("no DNS bootstrap resolver"))?;
            resolved = timeout_at(deadline, dial.bootstrap(&self.server, reference)).await??;
            &resolved
        };
        crate::platform::try_addresses(
            addresses.iter().copied(),
            deadline,
            |ip, until| async move {
                let dest = SocketAddr::new(ip, self.server_port);
                let mut reply = self.exchange_at(dial, packet, false, dest, until).await?;
                super::check_envelope(&reply, id, question)?;
                if reply.truncated() && self.kind == Transport::Udp {
                    // Retry the exact responder and detour. A second bootstrap
                    // could reorder the addresses or return a different set.
                    reply = self.exchange_at(dial, packet, true, dest, until).await?;
                    super::check_envelope(&reply, id, question)?;
                }
                Ok(reply)
            },
        )
        .await
    }
    async fn exchange_at(
        &self,
        dial: &impl DnsDial,
        packet: &[u8],
        tcp_fallback: bool,
        dest: SocketAddr,
        until: Instant,
    ) -> io::Result<Message> {
        let detour = (!self.detour.is_empty()).then_some(self.detour.as_str());
        let bytes = if self.kind == Transport::Udp && !tcp_fallback {
            dial.udp(dest, detour, packet, until).await?
        } else {
            let stream = dial.tcp(dest, detour, until).await?;
            match self.kind {
                Transport::Udp | Transport::Tcp => framed(stream, packet).await?,
                Transport::Tls | Transport::Https => {
                    let https = self.kind == Transport::Https;
                    let (name, client) = self
                        .tls
                        .prepared
                        .as_ref()
                        .ok_or_else(|| invalid("missing DNS TLS configuration"))?;
                    let stream = client.connect(name.clone(), stream).await?;
                    if https {
                        let http2 = stream.get_ref().1.alpn_protocol() == Some(b"h2");
                        return self.https(Box::new(stream), packet, http2).await;
                    } else {
                        framed(Box::new(stream), packet).await?
                    }
                }
                _ => return Err(invalid("unsupported DNS transport")),
            }
        };
        if bytes.len() > u16::MAX as usize {
            return Err(invalid("oversize DNS response"));
        }
        Message::from_vec(&bytes).map_err(|_| invalid("malformed DNS response"))
    }
    async fn https(&self, stream: Stream, packet: &[u8], http2: bool) -> io::Result<Message> {
        let name = &self.tls.server_name;
        let mut authority = if name.contains(':') {
            format!("[{name}]")
        } else {
            name.clone()
        };
        if self.server_port != 443 {
            authority.push_str(&format!(":{}", self.server_port));
        }
        let uri = if http2 {
            format!("https://{authority}{}", self.path)
        } else {
            self.path.clone()
        };
        let req = Request::post(uri)
            .header(HOST, authority)
            .header(CONTENT_TYPE, "application/dns-message")
            .header(ACCEPT, "application/dns-message")
            .body(Full::new(Bytes::copy_from_slice(packet)))
            .map_err(|_| invalid("invalid DoH request"))?;
        let io = TokioIo::new(stream);
        let (_driver, resp) = if http2 {
            let (mut client, conn) =
                hyper::client::conn::http2::handshake(TokioExecutor::new(), io)
                    .await
                    .map_err(io::Error::other)?;
            let driver = AbortOnDropHandle::new(tokio::spawn(conn));
            (
                driver,
                client.send_request(req).await.map_err(io::Error::other)?,
            )
        } else {
            let (mut client, conn) = hyper::client::conn::http1::handshake(io)
                .await
                .map_err(io::Error::other)?;
            let driver = AbortOnDropHandle::new(tokio::spawn(conn));
            (
                driver,
                client.send_request(req).await.map_err(io::Error::other)?,
            )
        };
        if !resp.status().is_success()
            || !resp
                .headers()
                .get(CONTENT_TYPE)
                .and_then(|v| v.to_str().ok())
                .and_then(|v| v.split(';').next())
                .is_some_and(|v| v.trim().eq_ignore_ascii_case("application/dns-message"))
        {
            return Err(invalid("invalid DoH response status or media type"));
        }
        let data = Limited::new(resp.into_body(), u16::MAX as usize)
            .collect()
            .await
            .map_err(|_| invalid("invalid or oversize DoH response"))?;
        Message::from_vec(&data.to_bytes()).map_err(|_| invalid("malformed DNS response"))
    }
}
async fn framed(mut stream: Stream, packet: &[u8]) -> io::Result<Vec<u8>> {
    stream
        .write_u16(u16::try_from(packet.len()).map_err(|_| invalid("oversize DNS query"))?)
        .await?;
    stream.write_all(packet).await?;
    stream.flush().await?;
    let mut reply = vec![0; usize::from(stream.read_u16().await?)];
    stream.read_exact(&mut reply).await?;
    Ok(reply)
}

async fn physical_query(
    request: &Message,
    mut packet: Vec<u8>,
    servers: &[crate::platform::NameServer],
    transports: Option<&PhysicalTransports>,
) -> io::Result<Message> {
    let question = request
        .query()
        .ok_or_else(|| invalid("missing DNS question"))?;
    let hosts = if cfg!(windows) {
        std::env::var_os("SystemRoot")
            .map(std::path::PathBuf::from)
            .unwrap_or_else(|| "C:\\Windows".into())
            .join("System32/drivers/etc/hosts")
    } else {
        "/etc/hosts".into()
    };
    let name = question.name().to_ascii();
    if matches!(
        question.query_type(),
        hickory_proto::rr::RecordType::A | hickory_proto::rr::RecordType::AAAA
    ) && let Ok(text) = std::fs::read_to_string(hosts)
    {
        let mut addresses = vec![];
        for line in text.lines() {
            let mut words = line.split('#').next().unwrap_or("").split_whitespace();
            let ip = words
                .next()
                .and_then(|v| v.parse::<std::net::IpAddr>().ok());
            if let Some(ip) = ip
                && words.any(|w| w.eq_ignore_ascii_case(name.trim_end_matches('.')))
            {
                addresses.push(ip);
            }
        }
        if !addresses.is_empty() {
            return local_response(request, addresses);
        }
    }
    let id = set_query_id(&mut packet)?;
    let packet = packet.as_slice();
    let mut last = invalid("no physical DNS server");
    for server in servers {
        let peer = server.address;
        let tcp_stream = || async {
            Ok::<Stream, io::Error>(Box::new(
                server.egress.tcp([peer], Default::default()).await?,
            ))
        };
        let exchange = |tcp| async move {
            let data = if tcp {
                framed(tcp_stream().await?, packet).await?
            } else {
                server.egress.dns_datagram(peer, packet).await?
            };
            let response =
                Message::from_vec(&data).map_err(|_| invalid("invalid physical DNS response"))?;
            super::check_envelope(&response, id, question)?;
            Ok::<_, io::Error>(response)
        };
        let attempt = async {
            if let Some(transports) = transports {
                let now = Instant::now();
                let first = transports.prefers_tcp(peer, now);
                let second = !first;
                let (response, used_tcp) =
                    match timeout_at(now + Duration::from_secs(1), exchange(first)).await {
                        Ok(Ok(reply)) if !reply.truncated() => (reply, first),
                        _ => (exchange(second).await?, second),
                    };
                if response.truncated() {
                    return Err(invalid("truncated physical DNS reply"));
                }
                transports.record(peer, used_tcp);
                return Ok(response);
            }
            let response = exchange(false).await?;
            if response.truncated() {
                return exchange(true).await;
            }
            Ok(response)
        };
        match timeout(Duration::from_secs(2), attempt).await {
            Ok(Ok(mut response)) => {
                // Local system answers follow network changes and never seed another link's cache.
                super::cache::retime(&mut response, 0);
                response.set_id(request.id());
                return Ok(response);
            }
            Ok(Err(err)) => last = err,
            Err(_) => last = io::ErrorKind::TimedOut.into(),
        }
    }
    Err(last)
}
async fn local_addresses(reply: &Message) -> io::Result<Message> {
    use hickory_proto::rr::RecordType;
    let q = reply
        .query()
        .ok_or_else(|| invalid("missing local DNS question"))?;
    if !matches!(q.query_type(), RecordType::A | RecordType::AAAA) {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "system DNS supports address lookups only",
        ));
    }
    // Wire questions are absolute. Give getaddrinfo the host spelling
    // used by the OS hosts database, including on a machine without DNS.
    let absolute = q.name().to_ascii();
    let hostname = absolute.strip_suffix('.').unwrap_or(&absolute);
    if !crate::wire::valid_host(hostname) {
        return Err(invalid("invalid local DNS name"));
    }
    let mut addresses = Vec::new();
    for address in tokio::net::lookup_host((hostname, 0)).await? {
        let ip = address.ip();
        if !addresses.contains(&ip) {
            addresses.push(ip);
        }
        if addresses.len() >= 256 {
            break;
        }
    }
    local_response(reply, addresses)
}
fn local_response(reply: &Message, addresses: Vec<std::net::IpAddr>) -> io::Result<Message> {
    use hickory_proto::{
        op::MessageType,
        rr::{
            RData, Record, RecordType,
            rdata::{A, AAAA},
        },
    };
    use std::net::IpAddr;
    let q = reply
        .query()
        .ok_or_else(|| invalid("missing DNS question"))?;
    let mut response = Message::new();
    response
        .set_id(reply.id())
        .set_message_type(MessageType::Response)
        .set_recursion_desired(reply.recursion_desired())
        .set_recursion_available(true)
        .add_query(q.clone());
    for ip in addresses {
        let data = match (q.query_type(), ip) {
            (RecordType::A, IpAddr::V4(v)) => RData::A(A(v)),
            (RecordType::AAAA, IpAddr::V6(v)) => RData::AAAA(AAAA(v)),
            _ => continue,
        };
        response.add_answer(Record::from_rdata(q.name().clone(), 0, data));
    }
    Ok(response)
}

#[cfg(test)]
mod tests {
    use super::*;
    use hickory_proto::{
        op::Query,
        rr::{Name, RecordType},
    };
    use tokio::net::{TcpListener, UdpSocket};

    fn answer(packet: &[u8]) -> io::Result<Vec<u8>> {
        let query = Message::from_vec(packet).map_err(io::Error::other)?;
        local_response(&query, vec!["192.0.2.10".parse().unwrap()])?
            .to_vec()
            .map_err(io::Error::other)
    }

    #[tokio::test]
    async fn physical_dns_reuses_fallback_and_recovers_when_tcp_stops() -> io::Result<()> {
        let tcp = TcpListener::bind("127.0.0.1:0").await?;
        let address = tcp.local_addr()?;
        let udp = UdpSocket::bind(address).await?;
        let servers = [crate::platform::NameServer {
            address,
            egress: Default::default(),
        }];
        let serve_tcp = AbortOnDropHandle::new(tokio::spawn(async move {
            for _ in 0..2 {
                let (mut client, _) = tcp.accept().await?;
                let mut packet = vec![0; usize::from(client.read_u16().await?)];
                client.read_exact(&mut packet).await?;
                let reply = answer(&packet)?;
                client.write_u16(reply.len() as u16).await?;
                client.write_all(&reply).await?;
            }
            Ok::<_, io::Error>(())
        }));
        let packet = Message::new()
            .set_id(123)
            .add_query(Query::query(
                Name::from_ascii("physical-transport.test.").unwrap(),
                RecordType::A,
            ))
            .to_vec()
            .unwrap();
        let request = Message::from_vec(&packet).unwrap();
        let preferences = PhysicalTransports::default();
        let mut received = [0; 512];

        // UDP is readable at the server but sends no answer. TCP must still
        // finish within the original physical resolver time budget.
        let first = physical_query(&request, packet.clone(), &servers, Some(&preferences)).await?;
        assert_eq!(first.id(), request.id());
        assert_eq!(first.answer_count(), 1);
        assert_eq!(udp.try_recv_from(&mut received)?.0, packet.len());
        assert!(preferences.prefers_tcp(address, Instant::now()));
        let second = physical_query(&request, packet.clone(), &servers, Some(&preferences)).await?;
        assert_eq!(second.answers(), first.answers());
        assert_eq!(
            udp.try_recv_from(&mut received).unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
        serve_tcp.await.map_err(io::Error::other)??;

        let serve_udp = AbortOnDropHandle::new(tokio::spawn(async move {
            let (len, from) = udp.recv_from(&mut received).await?;
            udp.send_to(&answer(&received[..len])?, from).await?;
            Ok::<_, io::Error>(())
        }));
        let restored =
            physical_query(&request, packet.clone(), &servers, Some(&preferences)).await?;
        assert_eq!(restored.answers(), first.answers());
        assert!(!preferences.prefers_tcp(address, Instant::now()));
        serve_udp.await.map_err(io::Error::other)??;
        Ok(())
    }
}
