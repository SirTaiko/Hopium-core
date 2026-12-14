// SPDX-License-Identifier: MIT
// See NOTICE.md for server authentication and flight-staging provenance.
//! Server-side REALITY transport using the fork's authenticated server-flight hooks.
mod auth;
mod buf_reader;
mod certificate;
mod hello;
mod stream;
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use rustls::{ServerConnection, crypto::aws_lc_rs, pki_types::DnsName};
use std::{io, sync::Arc};
pub use stream::Session;
use subtle::ConstantTimeEq;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
};
use zeroize::Zeroizing;
fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

#[derive(Clone, PartialEq)]
pub struct Server {
    sni: String,
    cover: (String, u16),
    private: Zeroizing<[u8; 32]>,
    ids: Vec<[u8; 8]>,
}
/// The caller owns a transparent fallback connection and can cancel the relay on shutdown.
pub enum Accepted {
    Authenticated(Box<Session>),
    Fallback(TcpStream, TcpStream),
}

impl Server {
    pub fn new(
        sni: &str,
        cover: &str,
        port: u16,
        private: &str,
        ids: &[String],
    ) -> io::Result<Self> {
        DnsName::try_from(sni).map_err(|_| invalid("invalid REALITY server_name"))?;
        if port == 0 || cover.is_empty() || ids.is_empty() {
            return Err(invalid("missing REALITY handshake target or short IDs"));
        }
        let key = Zeroizing::new(
            URL_SAFE_NO_PAD
                .decode(private)
                .map_err(|_| invalid("invalid REALITY private key"))?,
        );
        let private = Zeroizing::new(
            key.as_slice()
                .try_into()
                .map_err(|_| invalid("invalid REALITY private key length"))?,
        );
        let mut short_ids = Vec::new();
        for hex in ids {
            if hex.len() > 16
                || !hex.len().is_multiple_of(2)
                || !hex.bytes().all(|c| c.is_ascii_hexdigit())
            {
                return Err(invalid("invalid REALITY short ID"));
            }
            let mut id = [0; 8];
            for (i, dst) in id.iter_mut().take(hex.len() / 2).enumerate() {
                *dst = u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).expect("validated ASCII hex");
            }
            short_ids.push(id);
        }
        Ok(Self {
            sni: sni.to_owned(),
            cover: (cover.to_owned(), port),
            private,
            ids: short_ids,
        })
    }
    pub fn cover(&self) -> (&str, u16) {
        (&self.cover.0, self.cover.1)
    }
    pub async fn accept(&self, client: TcpStream) -> io::Result<Accepted> {
        let cover = TcpStream::connect(self.cover()).await?;
        self.accept_with_cover(client, cover).await
    }
    /// Use the caller's egress policy for the independent TLS cover connection.
    pub async fn accept_with_cover(
        &self,
        mut client: TcpStream,
        mut cover: TcpStream,
    ) -> io::Result<Accepted> {
        let mut raw = Vec::new();
        let mut msg = Vec::new();
        let mut acceptor = rustls::server::Acceptor::default();
        loop {
            let mut header = [0; 5];
            client.read_exact(&mut header).await?;
            let n = usize::from(u16::from_be_bytes([header[3], header[4]]));
            if header[0] != 22 || n == 0 || n > 16384 || raw.len() + n + 5 > 65535 {
                // Fallback forwards the rest of the stream, including any body.
                cover.write_all(&header).await?;
                return Ok(Accepted::Fallback(client, cover));
            }
            // Write the complete record together. Sending the five-byte header
            // first could leave the body waiting for a TCP ACK from the cover.
            let offset = raw.len();
            raw.extend_from_slice(&header);
            let start = raw.len();
            raw.resize(start + n, 0);
            client.read_exact(&mut raw[start..]).await?;
            cover.write_all(&raw[offset..]).await?;
            msg.extend_from_slice(&raw[start..]);
            let mut record = &raw[offset..];
            while !record.is_empty() {
                if acceptor.read_tls(&mut record)? == 0 {
                    return Err(invalid("ClientHello read stalled"));
                }
            }
            match acceptor.accept() {
                Ok(Some(h))
                    if h.client_hello()
                        .server_name()
                        .is_some_and(|s| s.eq_ignore_ascii_case(&self.sni)) =>
                {
                    break;
                }
                Ok(None) => continue,
                _ => return Ok(Accepted::Fallback(client, cover)),
            }
        }
        let mut normalized = vec![22, 3, 3];
        normalized.extend_from_slice(&(msg.len() as u16).to_be_bytes());
        normalized.extend_from_slice(&msg);
        let Some(key) = self.auth_key(&normalized) else {
            return Ok(Accepted::Fallback(client, cover));
        };
        let mut flight = Vec::new();
        let mut replay = Vec::new();
        for i in 0..6 {
            let mut head = [0; 5];
            cover.read_exact(&mut head).await?;
            replay.extend_from_slice(&head);
            let n = usize::from(u16::from_be_bytes([head[3], head[4]]));
            if n > 18432 || head[0] != [22, 20, 23, 23, 23, 23][i] || head[1..3] != [3, 3] {
                break;
            }
            let mut body = vec![0; n];
            cover.read_exact(&mut body).await?;
            replay.extend_from_slice(&body);
            flight.push(replay[replay.len() - n - 5..].to_vec());
            if (i == 0 && hello::validate_server_key_share(&flight[0]).is_err())
                || (i == 2 && n + 5 > 512)
            {
                break;
            }
        }
        let Some((tls, bytes)) = staged(&self.sni, &msg, &raw, &flight, &key) else {
            client.write_all(&replay).await?;
            return Ok(Accepted::Fallback(client, cover));
        };
        drop(cover);
        client.write_all(&bytes).await?;
        let mut session = Session::new(client, tls);
        session.finish().await?;
        Ok(Accepted::Authenticated(Box::new(session)))
    }
    fn auth_key(&self, hello: &[u8]) -> Option<Zeroizing<[u8; 32]>> {
        let random = hello::extract_client_random(hello).ok()?;
        let session = hello::extract_session_id_slice(hello)
            .ok()?
            .try_into()
            .ok()?;
        let shares = hello::extract_client_key_shares(hello).ok()?;
        let master = Zeroizing::new(
            auth::perform_ecdh(&self.private, shares.authentication_public_key().ok()?).ok()?,
        );
        let key = Zeroizing::new(auth::derive_auth_key(&master, &random[..20], b"REALITY").ok()?);
        let mut aad = hello[5..].to_vec();
        aad.get_mut(39..71)?.fill(0);
        let metadata =
            Zeroizing::new(auth::decrypt_session_id(session, &key, &random[20..], &aad).ok()?);
        self.ids
            .iter()
            .fold(0u8, |found, id| {
                found | id.ct_eq(&metadata[8..16]).unwrap_u8()
            })
            .ne(&0)
            .then_some(key)
    }
}

fn feed(conn: &mut ServerConnection, mut raw: &[u8]) -> io::Result<()> {
    while !raw.is_empty() {
        if conn.read_tls(&mut raw)? == 0 {
            return Err(invalid("TLS record read stalled"));
        }
        conn.process_new_packets()
            .map_err(|_| invalid("TLS record rejected"))?;
    }
    Ok(())
}

fn staged(
    name: &str,
    hello: &[u8],
    records: &[u8],
    flight: &[Vec<u8>],
    auth: &[u8; 32],
) -> Option<(ServerConnection, Vec<u8>)> {
    if !matches!(flight.len(), 3 | 6) || flight[1] != [20, 3, 3, 0, 1, 1] {
        return None;
    }
    if hello::validate_server_key_share(&flight[0]).is_err() {
        return None;
    }
    let lengths: Vec<_> = flight[2..].iter().map(Vec::len).collect();
    let plan = rustls::reality::FlightPlan::new(&lengths, None).ok()?;
    let mut provider = aws_lc_rs::default_provider();
    provider.kx_groups = vec![
        aws_lc_rs::kx_group::X25519MLKEM768,
        aws_lc_rs::kx_group::X25519,
    ];
    let prepared = rustls::reality::PreparedServerHello::new(hello, &flight[0][5..], &provider)
        .ok()?
        .with_flight_plan(plan);
    let server_hello = prepared.server_hello().to_vec();
    let (cert, identity) = certificate::generate_hmac_certificate(auth, name).ok()?;
    let cert = rustls::sign::CertifiedKey::new(
        vec![cert.der().clone()],
        Arc::new(certificate::RealitySigningKey::new(identity)),
    );
    let config = rustls::ServerConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .ok()?
        .with_no_client_auth()
        .with_cert_resolver(Arc::new(rustls::sign::SingleCertAndKey::from(cert)));
    let mut conn = ServerConnection::new_reality(Arc::new(config), prepared).ok()?;
    feed(&mut conn, records).ok()?;
    let mut bytes = Vec::new();
    while conn.wants_write() {
        if conn.write_tls(&mut bytes).ok()? == 0 {
            return None;
        }
    }
    let mut remaining = &bytes[..];
    for frame in flight {
        if remaining.get(..5) != frame.get(..5) {
            return None;
        }
        remaining = remaining.get(frame.len()..)?;
    }
    if !remaining.is_empty()
        || bytes.get(5..5 + server_hello.len()) != Some(server_hello.as_slice())
    {
        return None;
    }
    Some((conn, bytes))
}
