//! Linux UDP receive queues behind a single QUIC endpoint.
//!
//! The kernel hashes the network tuple, which can change during migration.
//! Feeding all queues to the same endpoint keeps connection IDs, handshakes
//! and the peer limit global. No second application-level packet queue.
use quinn::{
    AsyncUdpSocket, Runtime, UdpPoller,
    udp::{RecvMeta, Transmit},
};
use socket2::{Domain, Protocol, Socket, Type};
use std::{
    io::{self, IoSliceMut},
    net::{SocketAddr, UdpSocket},
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    task::{Context, Poll},
};

type SocketRef = Arc<dyn AsyncUdpSocket>;

fn wrap(s: UdpSocket, runtime: &dyn Runtime) -> io::Result<SocketRef> {
    let sock = socket2::SockRef::from(&s);
    // Keep the existing per-socket limits for UDP/GSO bursts.
    const BUFFER: usize = 256 * 1024;
    if sock.recv_buffer_size().is_ok_and(|size| size < BUFFER) {
        let _ = sock.set_recv_buffer_size(BUFFER);
    }
    if sock.send_buffer_size().is_ok_and(|size| size < BUFFER) {
        let _ = sock.set_send_buffer_size(BUFFER);
    }
    runtime.wrap_udp_socket(s)
}

pub(super) fn bind(addr: SocketAddr, count: usize, runtime: &dyn Runtime) -> io::Result<SocketRef> {
    let single = || wrap(UdpSocket::bind(addr)?, runtime);
    if count <= 1 {
        return single();
    }
    // Serialize the exclusive probe and group creation across engine instances.
    static BIND: std::sync::Mutex<()> = std::sync::Mutex::new(());
    let _guard = BIND.lock().unwrap();
    if addr.port() != 0 {
        drop(UdpSocket::bind(addr)?);
    }
    match group(addr, count, runtime) {
        Ok(v) => Ok(v),
        Err(e) if e.kind() == io::ErrorKind::AddrInUse => Err(e),
        Err(error) => {
            tracing::warn!(%error, "Hysteria2 UDP group unavailable, using one socket");
            single()
        }
    }
}

fn group(mut addr: SocketAddr, count: usize, runtime: &dyn Runtime) -> io::Result<SocketRef> {
    let mut sockets = Vec::with_capacity(count);
    for _ in 0..count {
        let socket = Socket::new(Domain::for_address(addr), Type::DGRAM, Some(Protocol::UDP))?;
        socket.set_reuse_port(true)?;
        socket.bind(&addr.into())?;
        let socket = wrap(socket.into(), runtime)?;
        addr = socket.local_addr()?;
        sockets.push(socket);
    }
    tracing::debug!(sockets = count, "Hysteria2 UDP listener");
    Ok(Arc::new(Group {
        sockets,
        cursor: AtomicUsize::new(0),
        addr,
    }))
}

#[derive(Debug)]
struct Group {
    sockets: Vec<SocketRef>,
    cursor: AtomicUsize,
    addr: SocketAddr,
}

#[derive(Debug)]
struct Writable(Vec<Pin<Box<dyn UdpPoller>>>);

impl UdpPoller for Writable {
    fn poll_writable(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        for p in &mut self.0 {
            if let Poll::Ready(result) = p.as_mut().poll_writable(cx) {
                return Poll::Ready(result);
            }
        }
        Poll::Pending
    }
}

impl AsyncUdpSocket for Group {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        Box::pin(Writable(
            self.sockets
                .iter()
                .map(|s| s.clone().create_io_poller())
                .collect(),
        ))
    }
    fn local_addr(&self) -> io::Result<SocketAddr> {
        Ok(self.addr)
    }
    fn max_transmit_segments(&self) -> usize {
        self.sockets
            .iter()
            .map(|s| s.max_transmit_segments())
            .min()
            .unwrap_or(1)
    }
    fn max_receive_segments(&self) -> usize {
        self.sockets
            .iter()
            .map(|s| s.max_receive_segments())
            .max()
            .unwrap_or(1)
    }
    fn may_fragment(&self) -> bool {
        self.sockets.iter().any(|s| s.may_fragment())
    }
    fn try_send(&self, t: &Transmit<'_>) -> io::Result<()> {
        // Prefer a stable transmit socket. Only wait if all sockets blocked.
        let start = usize::from(t.destination.port()) % self.sockets.len();
        for s in self.sockets[start..].iter().chain(&self.sockets[..start]) {
            match s.try_send(t) {
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
                r => return r,
            }
        }
        Err(io::ErrorKind::WouldBlock.into())
    }
    fn poll_recv(
        &self,
        cx: &mut Context<'_>,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        let start = self.cursor.load(Ordering::Relaxed);
        for i in (start..self.sockets.len()).chain(0..start) {
            if let Poll::Ready(result) = self.sockets[i].poll_recv(cx, bufs, meta) {
                self.cursor
                    .store((i + 1) % self.sockets.len(), Ordering::Relaxed);
                return Poll::Ready(result);
            }
        }
        Poll::Pending
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{future::poll_fn, time::Duration};
    use tokio::time::timeout;

    #[tokio::test]
    async fn port_zero_shares_one_address_and_releases_the_whole_group() {
        let runtime = quinn::default_runtime().unwrap();
        for loopback in ["127.0.0.1:0", "[::1]:0"] {
            let addr = loopback.parse().unwrap();
            let socket = group(addr, 3, runtime.as_ref()).unwrap();
            let local = socket.local_addr().unwrap();
            assert_ne!(local.port(), 0);
            assert_eq!(local.ip(), addr.ip());
            assert_eq!(
                bind(local, 2, runtime.as_ref()).unwrap_err().kind(),
                io::ErrorKind::AddrInUse
            );
            assert!(UdpSocket::bind(local).is_err());
            timeout(Duration::from_secs(3), async {
                let mut peers = Vec::new();
                for id in 0..24 {
                    let peer = tokio::net::UdpSocket::bind(addr).await.unwrap();
                    peer.send_to(&[id], local).await.unwrap();
                    peers.push(peer);
                }
                let mut ready = socket.clone().create_io_poller();
                for _ in &peers {
                    let mut data = [0; 8];
                    let mut meta = [RecvMeta::default()];
                    let count = poll_fn(|cx| {
                        socket.poll_recv(cx, &mut [IoSliceMut::new(&mut data)], &mut meta)
                    })
                    .await
                    .unwrap();
                    assert_eq!((count, meta[0].len), (1, 1));
                    let tx = Transmit {
                        destination: meta[0].addr,
                        contents: &data[..1],
                        ecn: None,
                        segment_size: None,
                        src_ip: None,
                    };
                    loop {
                        poll_fn(|cx| ready.as_mut().poll_writable(cx))
                            .await
                            .unwrap();
                        match socket.try_send(&tx) {
                            Err(e) if e.kind() == io::ErrorKind::WouldBlock => continue,
                            result => break result.unwrap(),
                        }
                    }
                }
                for (id, peer) in peers.into_iter().enumerate() {
                    let mut data = [0; 8];
                    assert_eq!(peer.recv_from(&mut data).await.unwrap(), (1, local));
                    assert_eq!(usize::from(data[0]), id);
                }
            })
            .await
            .unwrap();
            drop(socket);
            drop(UdpSocket::bind(local).unwrap());
        }
    }
}
