use crate::config::{InboundKind, OutboundKind};
#[cfg(feature = "vless-inbound")]
use crate::vless;
use crate::{
    config::{Inbound, Optimisation, User},
    datagram::{Destinations, Packet, Replies},
    engine::{DEADLINE, Shared, Slot, UDP_IDLE},
    options::ProxyProtocol,
    wire::{Target, encode_addr, invalid, read_addr},
};
use bytes::Bytes;
use hopium_hysteria2::diagnostics::stage;
use std::{
    io,
    net::{IpAddr, SocketAddr},
    sync::Arc,
};
use subtle::ConstantTimeEq;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpStream, UdpSocket},
    sync::mpsc,
    time::timeout,
};

pub(crate) enum Accepted {
    Tcp(TcpStream),
    #[cfg(feature = "hysteria2-inbound")]
    Hy(hopium_hysteria2::Request),
}

fn credentials(users: &[User], login: &[u8], password: &[u8]) -> bool {
    users.iter().fold(0u8, |ok, u| {
        ok | (u.username.as_bytes().ct_eq(login) & u.password.as_bytes().ct_eq(password))
            .unwrap_u8()
    }) != 0
}
pub(crate) async fn serve(
    slot: Slot,
    inbound: &Arc<Inbound>,
    accepted: Accepted,
) -> io::Result<()> {
    let shared = slot.shared();
    match accepted {
        Accepted::Tcp(tcp) => {
            let kind = if inbound.kind == InboundKind::Proxy(ProxyProtocol::Mixed) {
                let mut first = [0];
                if timeout(DEADLINE, tcp.peek(&mut first)).await?? == 0 {
                    return Ok(());
                }
                InboundKind::Proxy(if first[0] == 5 {
                    ProxyProtocol::Socks5
                } else {
                    ProxyProtocol::Http
                })
            } else {
                inbound.kind
            };
            match kind {
                InboundKind::Proxy(ProxyProtocol::Http) => {
                    crate::http::serve(slot, inbound.clone(), tcp).await
                }
                InboundKind::Proxy(ProxyProtocol::Socks5) => socks(shared, inbound, tcp).await,
                #[cfg(feature = "vless-inbound")]
                InboundKind::Vless => {
                    if let Some(server) = &inbound.vless_reality {
                        return vless::server::serve(shared, inbound, tcp, server).await;
                    }
                    let mut tcp = tcp;
                    let peer = Some(crate::process::Peer::tcp(
                        tcp.peer_addr()?,
                        tcp.local_addr()?,
                    ));
                    let req =
                        timeout(DEADLINE, vless::accept(&mut tcp, &inbound.vless_users)).await??;
                    let dst = Target::new(req.host, req.port)?;
                    match req.command {
                        vless::Command::Tcp => {
                            let mut payload = crate::sniff::TcpSource::new(async {
                                vless::respond(&mut tcp).await?;
                                Ok(tcp)
                            });
                            let flow = shared
                                .flow_with(&inbound.tag, &dst, "tcp", None, peer, &mut payload)
                                .await?;
                            let stream = flow.open_tcp().await?;
                            flow.relay(payload.replay().await?, stream).await
                        }
                        vless::Command::Udp => {
                            vless::respond(&mut tcp).await?;
                            // Plain VLESS has exactly one destination per TCP
                            // stream. Wait for the first frame before dialing,
                            // then let a busy UDP worker slow this reader only.
                            let first = timeout(UDP_IDLE, vless::read_packet(&mut tcp)).await??;
                            let (mut r, mut w) = tcp.into_split();
                            let (tx, rx) = mpsc::channel(4);
                            let _ = tx.try_send(first.into());
                            let (back, mut result) = mpsc::channel::<Bytes>(4);
                            let idle = crate::datagram::AssociationIdle::new();
                            let down = async {
                                while let Some(data) = result.recv().await {
                                    idle.record_packet();
                                    vless::write_packet(&mut w, &data).await?;
                                }
                                Ok(())
                            };
                            let relay = async {
                                let mut packets = crate::sniff::UdpPackets::new(rx);
                                let flow = shared
                                    .flow_with(&inbound.tag, &dst, "udp", None, peer, &mut packets)
                                    .await?;
                                let forwarding = crate::datagram::forward(
                                    &flow,
                                    &dst,
                                    packets,
                                    Replies::Backpressure(back),
                                    None,
                                );
                                tokio::select! {
                                    _ = flow.cancel.cancelled() => Ok(()),
                                    r = crate::datagram::drain_replies(forwarding, down) => r,
                                }
                            };
                            let up = async {
                                loop {
                                    let d = vless::read_packet(&mut r).await?;
                                    idle.record_packet();
                                    tx.send(d.into())
                                        .await
                                        .map_err(|_| io::ErrorKind::BrokenPipe)?;
                                }
                            };
                            tokio::select! {
                                r = up => r,
                                r = relay => r,
                                _ = idle.expired() => Ok(()),
                            }
                        }
                    }
                }
                _ => Err(invalid("unknown inbound")),
            }
        }
        #[cfg(feature = "hysteria2-inbound")]
        Accepted::Hy(hopium_hysteria2::Request::Tcp(req)) => {
            let dst = Target::parse(req.destination())?;
            let mut pending = Some(req);
            let mut payload =
                crate::sniff::TcpSource::new(async { pending.take().unwrap().accept().await });
            let result = async {
                let flow = stage(
                    "server.route",
                    shared.flow_with(&inbound.tag, &dst, "tcp", None, None, &mut payload),
                )
                .await?;
                let remote = stage("server.target_tcp", flow.open_tcp()).await?;
                Ok::<_, io::Error>((flow, remote))
            }
            .await;
            match result {
                Ok((flow, remote)) => flow.relay(payload.replay().await?, remote).await,
                Err(e) => {
                    drop(payload);
                    if let Some(req) = pending {
                        req.reject().await?;
                    }
                    Err(e)
                }
            }
        }
        #[cfg(feature = "hysteria2-inbound")]
        Accepted::Hy(hopium_hysteria2::Request::Udp(session)) => {
            crate::datagram::dispatch_hysteria(shared, &inbound.tag, session).await
        }
    }
}

async fn read_login(tcp: &mut TcpStream) -> io::Result<Vec<u8>> {
    let n = tcp.read_u8().await? as usize;
    let mut buf = vec![0; n];
    tcp.read_exact(&mut buf).await?;
    Ok(buf)
}
async fn handshake(tcp: &mut TcpStream, users: &[User]) -> io::Result<(u8, String, u16)> {
    if tcp.read_u8().await? != 5 {
        return Err(invalid("SOCKS5 required"));
    }
    let methods = read_login(tcp).await?;
    let method = if users.is_empty() { 0 } else { 2 };
    let chosen = if methods.contains(&method) {
        method
    } else {
        255
    };
    tcp.write_all(&[5, chosen]).await?;
    if chosen == 255 {
        return Err(invalid("no acceptable authentication method"));
    }
    if chosen == 2 {
        if tcp.read_u8().await? != 1 {
            return Err(invalid("invalid SOCKS authentication version"));
        }
        let username = read_login(tcp).await?;
        let password = read_login(tcp).await?;
        let ok = credentials(users, &username, &password);
        tcp.write_all(&[1, u8::from(!ok)]).await?;
        if !ok {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "SOCKS authentication failed",
            ));
        }
    }
    let mut msg = [0; 3];
    tcp.read_exact(&mut msg).await?;
    if msg[0] != 5 || msg[2] != 0 {
        return Err(invalid("invalid SOCKS request"));
    }
    let (host, port) = read_addr(tcp).await?;
    Ok((msg[1], host, port))
}
// A SOCKS reply always contains a literal socket address. Do not format
// the IP into a String just to parse it again in the generic name encoder.
fn reply_bytes(status: u8, addr: SocketAddr, msg: &mut [u8; 22]) -> &[u8] {
    msg[..3].copy_from_slice(&[5, status, 0]);
    let end = match addr.ip() {
        IpAddr::V4(ip) => {
            msg[3] = 1;
            msg[4..8].copy_from_slice(&ip.octets());
            8
        }
        IpAddr::V6(ip) => {
            msg[3] = 4;
            msg[4..20].copy_from_slice(&ip.octets());
            20
        }
    };
    msg[end..end + 2].copy_from_slice(&addr.port().to_be_bytes());
    &msg[..end + 2]
}

async fn reply(tcp: &mut TcpStream, status: u8, addr: SocketAddr) -> io::Result<()> {
    tcp.write_all(reply_bytes(status, addr, &mut [0; 22])).await
}

#[test]
fn literal_replies_match_the_wire_encoder_and_do_not_replay_bytes() {
    let mut storage = [0xff; 22];
    for status in [0, 2, 5, 7] {
        for addr in [
            "[2001:db8::1]:65535",
            "0.0.0.0:0",
            "[::ffff:192.0.2.1]:80",
            "127.0.0.1:53",
        ] {
            let addr: SocketAddr = addr.parse().unwrap();
            let mut reference = vec![5, status, 0];
            encode_addr(&addr.ip().to_string(), addr.port(), &mut reference).unwrap();
            assert_eq!(reply_bytes(status, addr, &mut storage), reference);
        }
    }
}

async fn socks(shared: &Arc<Shared>, inbound: &Inbound, mut tcp: TcpStream) -> io::Result<()> {
    if shared.optimisation() == Optimisation::Server {
        tcp.set_nodelay(true)?;
    }
    let (cmd, host, port) = timeout(DEADLINE, handshake(&mut tcp, &inbound.users)).await??;
    let zero = SocketAddr::from(([0, 0, 0, 0], 0));
    let owner_peer = Some(crate::process::Peer::tcp(
        tcp.peer_addr()?,
        tcp.local_addr()?,
    ));
    match cmd {
        1 => {
            let dst = Target::new(host, port)?;
            let mut acknowledged = false;
            let mut payload = crate::sniff::TcpSource::new(async {
                acknowledged = true;
                reply(&mut tcp, 0, zero).await?;
                Ok(&mut tcp)
            });
            let route = stage(
                "client.route",
                shared.flow_with(&inbound.tag, &dst, "tcp", None, owner_peer, &mut payload),
            )
            .await;
            let prefix = payload.into_prefix();
            let result = async {
                let flow = route?;
                let stream = if flow
                    .out()
                    .is_some_and(|out| out.kind == OutboundKind::Hysteria2)
                {
                    // A reset while waiting for QUIC stream credit cancels
                    // the pending open. A FIN only shuts down one direction:
                    // a server-first protocol can still need the reply.
                    let mut byte = [0];
                    tokio::select! {
                        biased;
                        Err(reset) = tcp.peek(&mut byte) => return Err(reset),
                        stream = flow.open_tcp() => stream?,
                    }
                } else {
                    flow.open_tcp().await?
                };
                Ok::<_, io::Error>((flow, stream))
            }
            .await;
            match result {
                Ok((flow, stream)) => {
                    if !acknowledged {
                        stage("client.socks_ok", reply(&mut tcp, 0, zero)).await?;
                    }
                    let local = crate::sniff::Replay::new(tcp, prefix);
                    // Consecutive Vision handshake fragments can otherwise
                    // wait for a delayed ACK on the SOCKS socket.
                    #[cfg(target_os = "linux")]
                    if flow.snapshot.cfg.optimisation == Optimisation::Client
                        && flow.out().is_some_and(|out| out.vision())
                    {
                        local.enable_nodelay()?;
                    }
                    flow.relay(local, stream).await
                }
                Err(e) => {
                    if !acknowledged {
                        tracing::debug!(kind=?e.kind(),"SOCKS open failed");
                        stage(
                            "client.socks_error",
                            reply(
                                &mut tcp,
                                if e.kind() == io::ErrorKind::PermissionDenied {
                                    2
                                } else {
                                    5
                                },
                                zero,
                            ),
                        )
                        .await?;
                    }
                    Err(e)
                }
            }
        }
        3 => {
            let peer = tcp.peer_addr()?.ip();
            if !host
                .parse::<IpAddr>()
                .is_ok_and(|ip| ip.is_unspecified() || ip == peer)
            {
                reply(&mut tcp, 2, zero).await?;
                return Err(invalid("invalid UDP source"));
            }
            let socket = UdpSocket::bind((tcp.local_addr()?.ip(), 0)).await?;
            reply(&mut tcp, 0, socket.local_addr()?).await?;
            let mut client = (port != 0).then(|| SocketAddr::new(peer, port));
            let (back, mut result) = mpsc::channel::<Packet>(4);
            let mut destinations =
                Destinations::new(shared, &inbound.tag, owner_peer, Replies::Socks(back));
            let mut buf = vec![0; 65535];
            let mut reply = Vec::new();
            let mut control = [0; 1];
            loop {
                tokio::select! {
                    _ = tokio::time::sleep(UDP_IDLE) => return Ok(()),
                    _ = tcp.read(&mut control) => return Ok(()),
                    dat = socket.recv_from(&mut buf) => {
                        let (n, from) = dat?;
                        if from.ip() != peer || client.is_some_and(|c| c != from) || !buf[..n].starts_with(&[0, 0, 0]) {
                            continue;
                        }
                        let mut data = &buf[3..n];
                        let Ok((host, port)) = read_addr(&mut data).await else { continue };
                        let Ok(dst) = Target::new(host, port) else { continue };
                        client = Some(from);
                        destinations.route_with(&dst, data.len(), || Bytes::copy_from_slice(data));
                    }
                    packet = result.recv() => {
                        let Some((src, data)) = packet else { return Ok(()) };
                        let Some(peer) = client else { continue };
                        reply.clear();
                        reply.extend_from_slice(&[0, 0, 0]);
                        encode_addr(&src.host, src.port, &mut reply)?;
                        if reply.len() + data.len() <= 65_507 {
                            reply.extend_from_slice(&data);
                            socket.send_to(&reply, peer).await?;
                        }
                    }
                }
            }
        }
        _ => {
            reply(&mut tcp, 7, zero).await?;
            Err(invalid("unsupported SOCKS command"))
        }
    }
}
pub(crate) fn basic_auth(users: &[User], header: Option<&hyper::header::HeaderValue>) -> bool {
    use base64::{Engine as _, engine::general_purpose::STANDARD};
    if users.is_empty() {
        return true;
    }
    let Some((scheme, token)) = header
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.split_once(' '))
    else {
        return false;
    };
    if !scheme.eq_ignore_ascii_case("basic") {
        return false;
    }
    let Ok(bytes) = STANDARD.decode(token) else {
        return false;
    };
    let Some(pos) = bytes.iter().position(|b| *b == b':') else {
        return false;
    };
    credentials(users, &bytes[..pos], &bytes[pos + 1..])
}
