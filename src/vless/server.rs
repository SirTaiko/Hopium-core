use super::{Command, vision::Vision, xudp::Response};
use hopium_reality_server::{Accepted, Server, Session};
use std::{
    io,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf},
    net::TcpStream,
    sync::mpsc,
    time::timeout,
};

use crate::{
    config::Inbound,
    datagram::{Destinations, Replies},
    engine::{DEADLINE, Shared, UDP_IDLE},
    wire::Target,
};

pub(crate) async fn serve(
    shared: &Arc<Shared>,
    inbound: &Inbound,
    tcp: TcpStream,
    cfg: &Server,
) -> io::Result<()> {
    let peer = Some(crate::process::Peer::tcp(
        tcp.peer_addr()?,
        tcp.local_addr()?,
    ));
    let mut tls = match timeout(DEADLINE, async {
        let (host, port) = cfg.cover();
        let cover = shared.cover_tcp(host, port).await?;
        cfg.accept_with_cover(tcp, cover).await
    })
    .await??
    {
        Accepted::Authenticated(t) => *t,
        Accepted::Fallback(mut client, mut cover) => {
            tokio::io::copy_bidirectional(&mut client, &mut cover).await?;
            return Ok(());
        }
    };
    let (user, destination) = timeout(DEADLINE, async {
        let user = super::authenticate(&mut tls, &inbound.vless_users).await?;
        let mut addons = [0; super::VISION_ADDONS.len()];
        if tls.read_u8().await? as usize != addons.len() {
            return Err(super::invalid("unexpected VLESS addons length"));
        }
        tls.read_exact(&mut addons).await?;
        if &addons != super::VISION_ADDONS {
            return Err(super::invalid("expected VLESS Vision flow"));
        }
        let destination = match tls.read_u8().await? {
            1 => {
                let (host, port) = super::read_target(&mut tls).await?;
                Some(Target::new(host, port)?)
            }
            super::MUX => None,
            _ => return Err(super::invalid("unsupported VLESS Vision command")),
        };
        Ok::<_, io::Error>((user, destination))
    })
    .await??;
    // Only the authenticated branch needs prompt writes. Vision can send
    // adjacent TLS records and XUDP may have only one small reply ready.
    tls.set_nodelay(true)?;
    if let Some(dst) = destination {
        let mut payload = crate::sniff::TcpSource::new(async {
            super::respond(&mut tls).await?;
            Ok(Vision::server(Box::new(Carrier(tls)), user, Command::Tcp))
        });
        let flow = shared
            .flow_with(&inbound.tag, &dst, "tcp", None, peer, &mut payload)
            .await?;
        // Vision can deliver the inner TLS change-cipher-spec and Finished
        // in separate writes. The destination needs both before replying.
        let outgoing = flow
            .open_tcp_with_direct_setup(|tcp| tcp.set_nodelay(true))
            .await?;
        return flow.relay(payload.replay().await?, outgoing).await;
    }
    super::respond(&mut tls).await?;
    let (mut r, mut w) =
        tokio::io::split(Vision::server(Box::new(Carrier(tls)), user, Command::Udp));
    // The pinned sing-box XUDP client opens a single session per byte stream.
    // Probe and validate the first frame before exposing a UDP association.
    let first = timeout(UDP_IDLE, read_frame(&mut r, None)).await??;
    let (session_id, mut dst, initial) =
        first.ok_or_else(|| super::invalid("missing initial XUDP datagram"))?;
    let (back, result) = mpsc::channel(4);
    let mut destinations =
        Destinations::new(shared, &inbound.tag, peer, Replies::Xudp(session_id, back));
    destinations.route(&dst, initial.into());
    let idle = crate::datagram::AssociationIdle::new();
    let up = async {
        while let Some((_, target, data)) = read_frame(&mut r, Some((session_id, &dst))).await? {
            idle.record_packet();
            dst = target;
            destinations.route(&dst, data.into());
        }
        Ok(())
    };
    let down = write_responses(&mut w, session_id, result, &idle);
    tokio::select! {
        r = up => r,
        r = down => r,
        _ = idle.expired() => Ok(()),
    }
}

async fn write_responses(
    w: &mut (impl AsyncWrite + Unpin),
    session_id: u16,
    mut result: mpsc::Receiver<Response>,
    idle: &crate::datagram::AssociationIdle,
) -> io::Result<()> {
    let mut encoder = super::xudp::Encoder::default();
    let mut next = None;
    loop {
        let mut response = match next.take() {
            Some(queued) => queued,
            None => match result.recv().await {
                Some(queued) => queued,
                None => break,
            },
        };
        next = response.coalesce(&mut result);
        idle.record_packet();
        match response {
            Response::Routed((src, data)) => {
                encoder
                    .write(w, session_id, &src.host, src.port, false, &data)
                    .await?
            }
            Response::Frame(frame) => {
                w.write_all(&frame).await?;
                w.flush().await?;
            }
        }
    }
    Ok(())
}

async fn read_frame<S: AsyncRead + Unpin>(
    s: &mut S,
    session: Option<(u16, &Target)>,
) -> io::Result<Option<(u16, Target, Vec<u8>)>> {
    loop {
        let len = s.read_u16().await? as usize;
        // Fixed mux header, UDP type, port, domain type/length/name, optional eight-byte global ID.
        if !(4..=super::xudp::MAX_META).contains(&len) {
            return Err(super::invalid("invalid XUDP metadata length"));
        }
        let mut frame = [0; super::xudp::MAX_META];
        s.read_exact(&mut frame[..len]).await?;
        let mut meta = &frame[..len];
        let id = meta.read_u16().await?;
        let command = meta.read_u8().await?;
        let flags = meta.read_u8().await?;
        if flags & !1 != 0 || session.is_some_and(|(active, _)| active != id) {
            return Err(super::invalid("unsupported XUDP session"));
        }
        if command == 3 && flags == 0 && session.is_some() {
            return Ok(None);
        }
        if command == 4 && flags == 0 {
            continue;
        }
        if command != if session.is_some() { 2 } else { 1 } {
            return Err(super::invalid("unexpected XUDP command"));
        }
        let dst = if !meta.is_empty() {
            if meta.read_u8().await? != 2 {
                return Err(super::invalid("expected UDP mux network"));
            }
            let (host, port) = super::read_target(&mut meta).await?;
            if !meta.is_empty() && !(command == 1 && meta.len() == 8) {
                return Err(super::invalid("unexpected XUDP metadata"));
            }
            Target::new(host, port)?
        } else {
            session
                .map(|(_, d)| d.clone())
                .ok_or_else(|| super::invalid("missing XUDP target"))?
        };
        if flags == 1 {
            return Ok(Some((id, dst, super::read_packet(s).await?)));
        }
        // Empty frames without data on existing sessions may be followed by application traffic.
        if session.is_none() {
            return Err(super::invalid("expected XUDP initial payload"));
        }
    }
}

struct Carrier(Session);
impl AsyncRead for Carrier {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_read(cx, buf)
    }
}
impl AsyncWrite for Carrier {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        b: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.0).poll_write(cx, b)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_shutdown(cx)
    }
}
#[cfg(target_os = "linux")]
pub(crate) fn is_vision(stream: &dyn crate::engine::IoStream) -> bool {
    (stream as &dyn std::any::Any).is::<crate::sniff::Replay<Vision>>()
}

#[cfg(target_os = "linux")]
pub(crate) fn raw_read(stream: &mut dyn crate::engine::IoStream) -> xray_transport::RawRead<'_> {
    use xray_transport::RawRead;
    let Some(replay) =
        (stream as &mut dyn std::any::Any).downcast_mut::<crate::sniff::Replay<Vision>>()
    else {
        return RawRead::Never;
    };
    replay
        .drained_mut()
        .map_or(RawRead::NotYet, Vision::raw_read)
}

impl xray_transport::TransportStream for Carrier {
    fn release_record_alignment(&mut self) {
        self.0.release_record_alignment();
    }

    #[cfg(target_os = "linux")]
    fn raw_read_direct(&mut self) -> xray_transport::RawRead<'_> {
        use xray_transport::RawRead;
        let Some(socket) = self.0.direct_reader() else {
            return RawRead::Never;
        };
        // Apply backpressure on unsent data only after authenticated
        // Vision has made the raw socket available. Leave in-flight data
        // and the kernel's send buffer autotuning alone.
        const LIMIT: u32 = 128 * 1024;
        let carrier = socket2::SockRef::from(socket);
        if carrier
            .tcp_notsent_lowat()
            .is_ok_and(|n| n == 0 || n > LIMIT)
        {
            let _ = carrier.set_tcp_notsent_lowat(LIMIT);
        }
        RawRead::Socket(socket)
    }
    fn poll_read_direct(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        b: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        self.0.raw_read(cx, b)
    }
    fn poll_write_direct(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        b: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.0.raw_write(cx, b)
    }
    fn poll_shutdown_direct(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<io::Result<()>> {
        self.0.raw_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vless::{reality::read_xudp_from, xudp::Encoder};

    #[tokio::test]
    async fn alternating_xudp_destinations_survive_a_stalled_writer() -> io::Result<()> {
        // The channel is full and the TCP writer cannot finish even one
        // frame. Keep the same future alive while the reader catches up.
        let (mut output, mut input) = tokio::io::duplex(7);
        let (tx, rx) = mpsc::channel(4);
        let mut encoder = Encoder::default();
        for seq in 0..4 {
            let item = if seq % 2 == 0 {
                let mut wire = Vec::new();
                encoder
                    .write(&mut wire, 0, "192.0.2.1", 53, false, &[seq; 160])
                    .await?;
                Response::Frame(wire[..].into())
            } else {
                Response::Routed((Target::new("2001:db8::1", 443)?, vec![seq; 160].into()))
            };
            tx.try_send(item).unwrap();
        }
        let idle = crate::datagram::AssociationIdle::new();
        let mut write = std::pin::pin!(write_responses(&mut output, 0, rx, &idle));
        assert!(futures_util::poll!(write.as_mut()).is_pending());
        assert_eq!(tx.capacity(), 2);
        drop(tx);
        let read = async {
            for i in 0..4 {
                let (src, data) = read_xudp_from(&mut input).await?;
                let expected = if i % 2 == 0 {
                    ("192.0.2.1", 53)
                } else {
                    ("2001:db8::1", 443)
                };
                assert_eq!(src, Some((expected.0.into(), expected.1)));
                assert_eq!(data, [i; 160]);
            }
            Ok::<_, io::Error>(())
        };
        timeout(std::time::Duration::from_secs(3), async {
            tokio::try_join!(write, read)
        })
        .await??;
        Ok(())
    }
}

#[cfg(all(test, target_os = "linux"))]
mod relay_tests;
