use std::{
    future::Future,
    io,
    pin::Pin,
    sync::Arc,
    task::{ready, Context, Poll},
    time::Instant,
};

use tokio::{
    io::Interest,
    time::{sleep_until, Sleep},
};

use super::{AsyncTimer, AsyncUdpSocket, Runtime, UdpPollHelper};

/// A Quinn runtime for Tokio
#[derive(Debug)]
pub struct TokioRuntime;

impl Runtime for TokioRuntime {
    fn new_timer(&self, t: Instant) -> Pin<Box<dyn AsyncTimer>> {
        Box::pin(sleep_until(t.into()))
    }

    fn spawn(&self, future: Pin<Box<dyn Future<Output = ()> + Send>>) {
        tokio::spawn(future);
    }

    fn wrap_udp_socket(&self, sock: std::net::UdpSocket) -> io::Result<Arc<dyn AsyncUdpSocket>> {
        Ok(Arc::new(UdpSocket {
            inner: udp::UdpSocketState::new((&sock).into())?,
            io: tokio::net::UdpSocket::from_std(sock)?,
        }))
    }

    fn now(&self) -> Instant {
        tokio::time::Instant::now().into_std()
    }
}

impl AsyncTimer for Sleep {
    fn reset(self: Pin<&mut Self>, t: Instant) {
        Self::reset(self, t.into())
    }
    fn poll(self: Pin<&mut Self>, cx: &mut Context) -> Poll<()> {
        Future::poll(self, cx)
    }
}

#[derive(Debug)]
struct UdpSocket {
    io: tokio::net::UdpSocket,
    inner: udp::UdpSocketState,
}

impl AsyncUdpSocket for UdpSocket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn super::UdpPoller>> {
        Box::pin(UdpPollHelper::new(move || {
            let socket = self.clone();
            async move { socket.io.writable().await }
        }))
    }

    fn try_send(&self, transmit: &udp::Transmit) -> io::Result<()> {
        self.io.try_io(Interest::WRITABLE, || {
            self.inner.send((&self.io).into(), transmit)
        })
    }

    fn poll_recv(
        &self,
        cx: &mut Context,
        bufs: &mut [std::io::IoSliceMut<'_>],
        meta: &mut [udp::RecvMeta],
    ) -> Poll<io::Result<usize>> {
        poll_read_io(&self.io, cx, || {
            self.inner.recv((&self.io).into(), bufs, meta)
        })
    }

    fn local_addr(&self) -> io::Result<std::net::SocketAddr> {
        self.io.local_addr()
    }

    fn may_fragment(&self) -> bool {
        self.inner.may_fragment()
    }

    fn max_transmit_segments(&self) -> usize {
        self.inner.max_gso_segments()
    }

    fn max_receive_segments(&self) -> usize {
        self.inner.gro_segments()
    }
}

fn poll_read_io(
    socket: &tokio::net::UdpSocket,
    cx: &mut Context<'_>,
    mut read: impl FnMut() -> io::Result<usize>,
) -> Poll<io::Result<usize>> {
    loop {
        ready!(socket.poll_recv_ready(cx))?;
        // Only WouldBlock clears readiness. Repeating other errors here can
        // spin forever and prevent the endpoint from noticing a dead reader.
        match socket.try_io(Interest::READABLE, &mut read) {
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => continue,
            result => return Poll::Ready(result),
        }
    }
}

#[cfg(test)]
#[tokio::test]
async fn read_io_surfaces_permanent_errors_without_spinning() {
    let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    socket
        .send_to(&[1], socket.local_addr().unwrap())
        .await
        .unwrap();
    let mut calls = 0;
    let result = std::future::poll_fn(|cx| {
        poll_read_io(&socket, cx, || {
            calls += 1;
            if calls == 1 {
                Err(io::ErrorKind::PermissionDenied.into())
            } else {
                Ok(0)
            }
        })
    })
    .await;
    assert_eq!(calls, 1);
    assert_eq!(result.unwrap_err().kind(), io::ErrorKind::PermissionDenied);
}

#[cfg(all(test, target_os = "linux"))]
#[tokio::test]
async fn tokio_send_preserves_udp_error_policy() -> io::Result<()> {
    use std::time::Duration;
    let _logs = tracing::subscriber::set_default(
        tracing_subscriber::fmt()
            .with_test_writer()
            .with_ansi(false)
            .finish(),
    );
    let receiver = tokio::net::UdpSocket::bind("127.0.0.1:0").await?;
    let io = tokio::net::UdpSocket::bind("127.0.0.1:0").await?;
    let socket = UdpSocket {
        inner: udp::UdpSocketState::new((&io).into())?,
        io,
    };
    let oversized = vec![0; 65536];
    let mut tx = udp::Transmit {
        destination: receiver.local_addr()?,
        ecn: None,
        contents: &oversized,
        segment_size: None,
        src_ip: None,
    };
    // A real sendmsg error does not imply a failed endpoint. The Unix
    // adapter absorbs MTU probes and other errors except WouldBlock.
    for invalid_port in [false, true] {
        if invalid_port {
            tx.contents = b"bad port";
            tx.destination.set_port(0);
        }
        socket.io.writable().await?;
        let err = socket.inner.try_send((&socket.io).into(), &tx).unwrap_err();
        assert_ne!(err.kind(), io::ErrorKind::WouldBlock);
        socket.try_send(&tx)?;
    }
    tx.contents = b"ok";
    tx.destination = receiver.local_addr()?;
    socket.try_send(&tx)?;
    let mut data = [0; 16];
    let n = tokio::time::timeout(Duration::from_secs(1), receiver.recv(&mut data)).await??;
    assert_eq!(&data[..n], b"ok");
    Ok(())
}
