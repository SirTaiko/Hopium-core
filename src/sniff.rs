//! Bounded, non-destructive inspection. Protocol detection is only requested
//! when evaluation actually reaches a matching `sniff` action.
mod quic;
use crate::{options::Protocol, wire::valid_name};
use bytes::{Buf, Bytes, BytesMut};
use hickory_proto::op::{Message, MessageType, OpCode};
use std::{
    collections::VecDeque,
    future::Future,
    io,
    pin::Pin,
    task::{Context, Poll},
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, ReadBuf},
    sync::mpsc,
    time::{Instant, timeout_at},
};
use tokio_rustls::rustls;
const MAX: usize = 32 * 1024;
#[derive(Default, Clone)]
pub(crate) struct Found {
    pub protocol: &'static str,
    pub domain: Option<String>,
}
enum Check {
    Hit(Found),
    More,
    Miss,
}
fn found(protocol: &'static str, domain: Option<&str>) -> Check {
    Check::Hit(Found {
        protocol,
        domain: domain
            .filter(|s| valid_name(s) && s.parse::<std::net::IpAddr>().is_err())
            .map(|s| s.trim_end_matches('.').to_ascii_lowercase()),
    })
}
fn dns(bytes: &[u8]) -> Check {
    if bytes.len() < 12 {
        return Check::More;
    }
    if bytes[2] & 0xf8 != 0 || bytes[4..6] != [0, 1] {
        return Check::Miss;
    }
    if Message::from_vec(bytes).is_ok_and(|m| {
        m.message_type() == MessageType::Query
            && m.op_code() == OpCode::Query
            && m.queries().len() == 1
    }) {
        found("dns", None)
    } else {
        Check::Miss
    }
}
fn tls(bytes: &[u8]) -> Check {
    if bytes.is_empty() {
        return Check::More;
    }
    if bytes[0] != 22 || bytes.get(1).is_some_and(|b| *b != 3) {
        return Check::Miss;
    }
    let mut accept = rustls::server::Acceptor::default();
    let mut reader = std::io::Cursor::new(bytes);
    while reader.position() < (bytes.len() as u64) {
        if !matches!(accept.read_tls(&mut reader),Ok(n) if n>0) {
            return Check::Miss;
        }
        match accept.accept() {
            Ok(Some(ch)) => return found("tls", ch.client_hello().server_name()),
            Ok(None) => {}
            Err(_) => return Check::Miss,
        }
    }
    Check::More
}
fn http(bytes: &[u8]) -> Check {
    let method = bytes.iter().take_while(|c| **c != b' ').take(17);
    if method.clone().count() > 16 || !method.clone().all(|c| c.is_ascii_uppercase() || *c == b'-')
    {
        return Check::Miss;
    }
    let mut fields = [httparse::EMPTY_HEADER; 64];
    let mut req = httparse::Request::new(&mut fields);
    match req.parse(bytes) {
        Ok(httparse::Status::Complete(_)) => {
            let host = req
                .headers
                .iter()
                .find(|h| h.name.eq_ignore_ascii_case("host"))
                .and_then(|h| std::str::from_utf8(h.value).ok())
                .and_then(|name| name.trim().parse::<hyper::http::uri::Authority>().ok());
            found(
                "http",
                host.as_ref().map(|a| a.host().trim_matches(['[', ']'])),
            )
        }
        Ok(httparse::Status::Partial) => Check::More,
        Err(_) => Check::Miss,
    }
}
fn tcp_packet(bytes: &[u8], name: &str) -> Check {
    match name {
        "tls" => tls(bytes),
        "http" => http(bytes),
        "dns" => {
            if bytes.len() < 2 {
                return Check::More;
            }
            let n = usize::from(u16::from_be_bytes([bytes[0], bytes[1]]));
            if !(12..=MAX - 2).contains(&n) {
                return Check::Miss;
            }
            if bytes.len() >= 8 && (bytes[4] & 0xf8 != 0 || bytes[6..8] != [0, 1]) {
                return Check::Miss;
            }
            if bytes.len() < n + 2 {
                Check::More
            } else {
                dns(&bytes[2..n + 2])
            }
        }
        _ => Check::Miss,
    }
}
fn choose(names: &[Protocol], mut check: impl FnMut(&str) -> Check) -> Check {
    let mut incomplete = false;
    for name in names {
        match check(name.as_str()) {
            hit @ Check::Hit(_) => return hit,
            Check::More => incomplete = true,
            Check::Miss => {}
        }
    }
    if incomplete { Check::More } else { Check::Miss }
}
#[async_trait::async_trait]
pub(crate) trait Source: Send {
    async fn sniff(&mut self, names: &[Protocol], wait: Duration) -> io::Result<Found>;
}
#[async_trait::async_trait]
impl Source for Found {
    async fn sniff(&mut self, names: &[Protocol], _: Duration) -> io::Result<Found> {
        Ok(if names.iter().any(|name| name.as_str() == self.protocol) {
            self.clone()
        } else {
            Self::default()
        })
    }
}
/// Some application protocols require a positive CONNECT/upgrade response
/// before the client sends payload. Defer that response to the first sniff or
/// to a successful outbound dial when no matching rule inspects the payload.
pub(crate) struct TcpSource<T, F> {
    open: Option<F>,
    inner: Option<T>,
    prefix: BytesMut,
}
impl<T, F> TcpSource<T, F>
where
    F: Future<Output = io::Result<T>>,
{
    pub fn new(open: F) -> Self {
        Self {
            open: Some(open),
            inner: None,
            prefix: BytesMut::new(),
        }
    }
    async fn open(&mut self) -> io::Result<()> {
        if let Some(open) = self.open.take() {
            self.inner = Some(open.await?);
        }
        Ok(())
    }
    /// Return the inspected bytes while releasing the borrow on a stream
    /// that must remain accessible during outbound setup.
    pub fn into_prefix(self) -> BytesMut {
        self.prefix
    }

    pub async fn replay(mut self) -> io::Result<Replay<T>> {
        self.open().await?;
        Ok(Replay::new(self.inner.unwrap(), self.prefix))
    }
}
#[async_trait::async_trait]
impl<T, F> Source for TcpSource<T, F>
where
    T: AsyncRead + Unpin + Send,
    F: Future<Output = io::Result<T>> + Send,
{
    async fn sniff(&mut self, names: &[Protocol], wait: Duration) -> io::Result<Found> {
        if !names
            .iter()
            .any(|n| matches!(n.as_str(), "tls" | "http" | "dns"))
        {
            return Ok(Found::default());
        }
        let deadline = Instant::now() + wait;
        self.open().await?;
        loop {
            match choose(names, |name| tcp_packet(&self.prefix, name)) {
                Check::Hit(found) => return Ok(found),
                Check::Miss => return Ok(Found::default()),
                Check::More => {}
            }
            if self.prefix.len() >= MAX {
                return Ok(Found::default());
            }
            let cap = 4096.min(MAX - self.prefix.len());
            if self.prefix.len() == self.prefix.capacity() {
                self.prefix.reserve(cap);
            }
            let reader = self.inner.as_mut().unwrap();
            match timeout_at(deadline, reader.take(cap as u64).read_buf(&mut self.prefix)).await {
                Ok(Ok(0)) | Err(_) => return Ok(Found::default()),
                Ok(Ok(_)) => {}
                Ok(Err(e)) => return Err(e),
            }
        }
    }
}
pub(crate) struct Replay<T> {
    inner: T,
    prefix: BytesMut,
}
impl<T> Replay<T> {
    pub fn new(inner: T, prefix: BytesMut) -> Self {
        Self { inner, prefix }
    }

    #[cfg(feature = "tun")]
    pub fn into_parts(self) -> (T, BytesMut) {
        (self.inner, self.prefix)
    }
}
#[cfg(all(
    target_os = "linux",
    any(feature = "vless-inbound", feature = "hysteria2-inbound")
))]
impl<T> Replay<T> {
    pub fn drained_mut(&mut self) -> Option<&mut T> {
        self.prefix.is_empty().then_some(&mut self.inner)
    }
}
#[cfg(target_os = "linux")]
impl Replay<tokio::net::tcp::ReadHalf<'_>> {
    pub(crate) fn read_socket(&self) -> &tokio::net::TcpStream {
        self.inner.as_ref()
    }
}
#[cfg(target_os = "linux")]
impl Replay<tokio::net::TcpStream> {
    pub fn split_for_relay(
        &mut self,
    ) -> (
        Replay<tokio::net::tcp::ReadHalf<'_>>,
        tokio::net::tcp::WriteHalf<'_>,
    ) {
        let (input, output) = self.inner.split();
        (Replay::new(input, std::mem::take(&mut self.prefix)), output)
    }

    pub fn enable_nodelay(&self) -> io::Result<()> {
        self.inner.set_nodelay(true)
    }

    pub fn plain_socket(&self) -> Option<&tokio::net::TcpStream> {
        self.prefix.is_empty().then_some(&self.inner)
    }
}
impl<T: AsyncRead + Unpin> AsyncRead for Replay<T> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.prefix.is_empty() {
            return Pin::new(&mut self.inner).poll_read(cx, buf);
        }
        let n = buf.remaining().min(self.prefix.len());
        buf.put_slice(&self.prefix[..n]);
        self.prefix.advance(n);
        if self.prefix.is_empty() {
            self.prefix = BytesMut::new();
        }
        Poll::Ready(Ok(()))
    }
}
impl<T: AsyncWrite + Unpin> AsyncWrite for Replay<T> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, data)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}
/// Keep the original datagram together with its payload offset during
/// inspection. Proxy packets have no IP header, TUN packets retain theirs.
pub(crate) struct Captured {
    pub packet: Bytes,
    pub offset: usize,
    #[cfg(feature = "tun")]
    pub can_fragment: bool,
}
#[cfg(feature = "tun")]
impl From<hopium_netstack::Datagram<'_>> for Captured {
    fn from(data: hopium_netstack::Datagram<'_>) -> Self {
        let can_fragment = data.can_fragment;
        let (packet, offset) = data.into_packet();
        Self {
            packet,
            offset,
            can_fragment,
        }
    }
}
impl Captured {
    pub fn payload(&self) -> &[u8] {
        &self.packet[self.offset..]
    }

    #[cfg(feature = "tun")]
    pub fn quote(&self) -> Option<&[u8]> {
        if self.offset == 0 {
            return None;
        }
        hopium_netstack::icmp_quote(&self.packet)
    }
}
enum UdpInput {
    Proxy(mpsc::Receiver<Bytes>),
    #[cfg(feature = "tun")]
    Tun(mpsc::Receiver<Captured>),
}
impl UdpInput {
    async fn receive(&mut self) -> Option<Captured> {
        match self {
            Self::Proxy(rx) => rx.recv().await.map(|packet| Captured {
                packet,
                offset: 0,
                #[cfg(feature = "tun")]
                can_fragment: false,
            }),
            #[cfg(feature = "tun")]
            Self::Tun(rx) => rx.recv().await,
        }
    }
}

pub(crate) struct UdpPackets {
    prefix: VecDeque<Captured>,
    rx: UdpInput,
}
impl UdpPackets {
    pub fn new(rx: mpsc::Receiver<Bytes>) -> Self {
        Self {
            prefix: VecDeque::new(),
            rx: UdpInput::Proxy(rx),
        }
    }
    #[cfg(feature = "tun")]
    pub fn tun(rx: mpsc::Receiver<Captured>) -> Self {
        Self {
            prefix: VecDeque::new(),
            rx: UdpInput::Tun(rx),
        }
    }
    // Only the TUN input can supply extra frames to a ready XUDP write.
    // Keep an oversized record at the head of the sniff replay queue.
    #[cfg(feature = "tun")]
    pub(crate) fn ready_tun(&mut self, limit: usize) -> Option<Captured> {
        let UdpInput::Tun(rx) = &mut self.rx else {
            return None;
        };
        let item = self.prefix.pop_front().or_else(|| rx.try_recv().ok())?;
        if item.payload().len() > limit {
            self.prefix.push_front(item);
            return None;
        }
        Some(item)
    }

    pub async fn recv_record(&mut self) -> Option<Captured> {
        if let Some(packet) = self.prefix.pop_front() {
            Some(packet)
        } else {
            self.rx.receive().await
        }
    }
    pub async fn recv_frame(&mut self) -> Option<(Bytes, usize)> {
        let captured = self.recv_record().await?;
        Some((captured.packet, captured.offset))
    }
    pub async fn recv(&mut self) -> Option<Bytes> {
        let (mut packet, offset) = self.recv_frame().await?;
        packet.advance(offset);
        Some(packet)
    }
}
#[async_trait::async_trait]
impl Source for UdpPackets {
    async fn sniff(&mut self, names: &[Protocol], wait: Duration) -> io::Result<Found> {
        if !names.iter().any(|s| matches!(s.as_str(), "dns" | "quic")) {
            return Ok(Found::default());
        }
        let deadline = Instant::now() + wait;
        loop {
            if let Some(first) = self.prefix.front() {
                match choose(names, |n| match n {
                    "dns" => match dns(first.payload()) {
                        Check::More => Check::Miss,
                        c => c,
                    },
                    "quic" => quic::inspect(&self.prefix),
                    _ => Check::Miss,
                }) {
                    Check::Hit(value) => return Ok(value),
                    Check::Miss => break,
                    Check::More => {}
                }
            }
            if self.prefix.len() >= 8
                || self.prefix.iter().map(|p| p.payload().len()).sum::<usize>() >= MAX
            {
                break;
            }
            match timeout_at(deadline, self.rx.receive()).await {
                Ok(Some(packet)) => self.prefix.push_back(packet),
                _ => break,
            }
        }
        Ok(Found::default())
    }
}

#[cfg(all(test, feature = "tun"))]
mod capture_tests {
    use super::*;
    fn frame(v6: bool, id: u8, size: usize) -> Captured {
        let offset = if v6 { 48 } else { 28 };
        let mut bytes = vec![id; offset + size];
        bytes[0] = if v6 { 0x60 } else { 0x45 };
        Captured {
            packet: Bytes::from(bytes),
            offset,
            can_fragment: !v6,
        }
    }
    #[tokio::test]
    async fn sniffed_udp_keeps_the_original_prefix_for_in_place_encapsulation() {
        let (tx, rx) = mpsc::channel(1);
        let mut packets = UdpPackets::tun(rx);
        for v6 in [false, true] {
            let frame = frame(v6, 0x7b, 1152);
            let ptr = frame.packet.as_ptr();
            let offset = frame.offset;
            tx.send(frame).await.unwrap();
            for name in [Protocol::Dns, Protocol::Quic] {
                packets
                    .sniff(&[name], Duration::from_secs(1))
                    .await
                    .unwrap();
            }
            let (replayed, start) = packets.recv_frame().await.unwrap();
            assert_eq!(start, offset);
            assert_eq!(replayed.as_ptr(), ptr);
            assert!(replayed.is_unique());
            assert_eq!(&replayed[start..], [0x7b; 1152]);
        }
    }

    #[tokio::test]
    async fn relay_owns_the_original_frame_without_a_quote_clone() {
        let (tx, rx) = mpsc::channel(1);
        let mut relay = UdpPackets::tun(rx);
        for v6 in [true, false] {
            for n in [0, 160, 1400] {
                let packet = frame(v6, 33, n);
                let ptr = packet.packet.as_ptr();
                tx.send(packet).await.unwrap();
                let (data, offset) = relay.recv_frame().await.unwrap();
                assert_eq!(data.as_ptr(), ptr);
                assert!(data.is_unique());
                assert_eq!(&data[offset..], vec![33; n]);
            }
        }
    }

    #[tokio::test]
    async fn replay_then_direct_keeps_the_correct_icmp_quote() {
        let (tx, rx) = mpsc::channel(3);
        let mut relay = UdpPackets::tun(rx);
        tx.send(frame(false, 0, 3)).await.unwrap();
        tx.send(frame(true, 7, 1500)).await.unwrap();
        tx.send(frame(false, 19, 1500)).await.unwrap();
        relay
            .sniff(&[Protocol::Dns], Duration::from_secs(1))
            .await
            .unwrap();
        let data = relay.recv().await.unwrap();
        assert_eq!(&data[..], [0; 3]);
        for (limit, id) in [(1232, 7), (548, 19)] {
            let record = relay.recv_record().await.unwrap();
            let quote = record.quote().unwrap();
            assert_eq!(quote.len(), limit);
            assert_eq!(quote[1], id);
            assert_eq!(record.can_fragment, id == 19);
            assert_eq!(record.payload(), vec![id; 1500]);
            assert!(record.packet.is_unique());
        }
    }
}
