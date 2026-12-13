use mvpn_reality_server::{Accepted, Server, Session};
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
use xray_proxy::vless::{DEFAULT_VISION_SEED, VisionStream, VisionStreamIo};

use crate::{
    config::Inbound,
    datagram::{Packet, dispatch},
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
        let n = tls.read_u8().await? as usize;
        let mut addons = vec![0; n];
        tls.read_exact(&mut addons).await?;
        if addons != b"\x0a\x10xtls-rprx-vision" {
            return Err(super::invalid("expected VLESS Vision flow"));
        }
        let destination = match tls.read_u8().await? {
            1 => {
                let (host, port) = super::read_target(&mut tls).await?;
                Some(Target::new(&host, port)?)
            }
            3 => None,
            _ => return Err(super::invalid("unsupported VLESS Vision command")),
        };
        Ok::<_, io::Error>((user, destination))
    })
    .await??;
    if let Some(dst) = destination {
        // The small VLESS response may still be unacknowledged when the
        // destination's TLS handshake arrives. Avoid waiting for a delayed ACK.
        tls.set_nodelay(true)?;
        let mut payload = crate::sniff::TcpSource::new(async {
            super::respond(&mut tls).await?;
            Ok(VisionStream::new(Carrier(tls), user, DEFAULT_VISION_SEED))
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
        tokio::io::split(VisionStream::new(Carrier(tls), user, DEFAULT_VISION_SEED));
    // The pinned sing-box XUDP client opens a single session per byte stream.
    // Probe and validate the first frame before exposing a UDP association.
    let first = timeout(UDP_IDLE, read_frame(&mut r, None)).await??;
    let (session_id, mut dst, initial) =
        first.ok_or_else(|| super::invalid("missing initial XUDP datagram"))?;
    let (send, recv) = mpsc::channel(4);
    send.send((dst.clone(), initial.into()))
        .await
        .map_err(|_| io::ErrorKind::BrokenPipe)?;
    let (back, mut result) = mpsc::channel::<Packet>(4);
    let idle = crate::datagram::AssociationIdle::new();
    let up = async {
        while let Some((_, target, data)) = read_frame(&mut r, Some((session_id, &dst))).await? {
            idle.record_packet();
            dst = target;
            send.send((dst.clone(), data.into()))
                .await
                .map_err(|_| io::ErrorKind::BrokenPipe)?;
        }
        Ok(())
    };
    let down = async {
        while let Some((src, data)) = result.recv().await {
            idle.record_packet();
            let target = super::reality::target(super::Command::Udp, &src.host, src.port)?;
            let mut frame = xray_proxy::vless::encode_xudp_keep_packet(Some(&target), &data)
                .map_err(|_| super::invalid("invalid XUDP reply"))?;
            frame[2..4].copy_from_slice(&session_id.to_be_bytes());
            w.write_all(&frame).await?;
            w.flush().await?;
        }
        Ok(())
    };
    tokio::select! {r=up=>r,r=down=>r,_=idle.expired()=>Ok(()),_=dispatch(shared,&inbound.tag,peer,recv,back)=>Ok(())}
}

async fn read_frame<S: AsyncRead + Unpin>(
    s: &mut S,
    session: Option<(u16, &Target)>,
) -> io::Result<Option<(u16, Target, Vec<u8>)>> {
    loop {
        let len = s.read_u16().await? as usize;
        // Fixed mux header, UDP type, port, domain type/length/name, optional eight-byte global ID.
        if !(4..=273).contains(&len) {
            return Err(super::invalid("invalid XUDP metadata length"));
        }
        let mut frame = vec![0; len];
        s.read_exact(&mut frame).await?;
        let mut meta = &frame[..];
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
            Target::new(&host, port)?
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
pub(crate) fn raw_read(stream: &mut dyn crate::engine::IoStream) -> xray_proxy::vless::RawRead<'_> {
    use xray_proxy::vless::RawRead;
    let Some(replay) = (stream as &mut dyn std::any::Any)
        .downcast_mut::<crate::sniff::Replay<VisionStream<Carrier>>>()
    else {
        return RawRead::Never;
    };
    replay
        .drained_mut()
        .map_or(RawRead::NotYet, VisionStream::raw_read)
}

impl VisionStreamIo for Carrier {
    #[cfg(target_os = "linux")]
    fn raw_read_direct(&mut self) -> xray_proxy::vless::RawRead<'_> {
        use xray_proxy::vless::RawRead;
        self.0
            .direct_reader()
            .map_or(RawRead::Never, RawRead::Socket)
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
