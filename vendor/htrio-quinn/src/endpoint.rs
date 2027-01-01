use std::{
    collections::VecDeque,
    fmt,
    future::Future,
    io,
    io::IoSliceMut,
    mem,
    net::{SocketAddr, SocketAddrV6},
    pin::Pin,
    str,
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
    task::{Context, Poll, Waker},
};

#[cfg(all(not(wasm_browser), any(feature = "aws-lc-rs", feature = "ring")))]
use crate::runtime::default_runtime;
use crate::{
    runtime::{AsyncUdpSocket, Runtime},
    udp_transmit,
};
use bytes::{Bytes, BytesMut};
use pin_project_lite::pin_project;
use proto::{
    self as proto, ClientConfig, ConnectError, ConnectionError, ConnectionHandle, DatagramEvent,
    EndpointEvent, ServerConfig,
};
use rustc_hash::FxHashMap;
#[cfg(all(not(wasm_browser), any(feature = "aws-lc-rs", feature = "ring"),))]
use socket2::{Domain, Protocol, Socket, Type};
use tokio::sync::{Notify, futures::Notified, mpsc};
use tracing::{Instrument, Span};
use udp::{BATCH_SIZE, RecvMeta};

use crate::{
    ConnectionEvent, EndpointConfig, IO_LOOP_BOUND, Instant, RECV_TIME_BOUND, VarInt,
    connection::Connecting, incoming::Incoming, work_limiter::WorkLimiter,
};

/// A QUIC endpoint.
///
/// An endpoint corresponds to a single UDP socket, may host many connections, and may act as both
/// client and server for different connections.
///
/// May be cloned to obtain another handle to the same endpoint.
#[derive(Debug, Clone)]
pub struct Endpoint {
    pub(crate) inner: EndpointRef,
    pub(crate) default_client_config: Option<ClientConfig>,
    runtime: Arc<dyn Runtime>,
}

impl Endpoint {
    /// Helper to construct an endpoint for use with outgoing connections only
    ///
    /// Note that `addr` is the *local* address to bind to, which should usually be a wildcard
    /// address like `0.0.0.0:0` or `[::]:0`, which allow communication with any reachable IPv4 or
    /// IPv6 address respectively from an OS-assigned port.
    ///
    /// If an IPv6 address is provided, attempts to make the socket dual-stack so as to allow
    /// communication with both IPv4 and IPv6 addresses. As such, calling `Endpoint::client` with
    /// the address `[::]:0` is a reasonable default to maximize the ability to connect to other
    /// address. For example:
    ///
    /// ```
    /// quinn::Endpoint::client((std::net::Ipv6Addr::UNSPECIFIED, 0).into());
    /// ```
    ///
    /// Some environments may not allow creation of dual-stack sockets, in which case an IPv6
    /// client will only be able to connect to IPv6 servers. An IPv4 client is never dual-stack.
    #[cfg(all(not(wasm_browser), any(feature = "aws-lc-rs", feature = "ring")))] // `EndpointConfig::default()` is only available with these
    pub fn client(addr: SocketAddr) -> io::Result<Self> {
        let socket = Socket::new(Domain::for_address(addr), Type::DGRAM, Some(Protocol::UDP))?;
        if addr.is_ipv6()
            && let Err(e) = socket.set_only_v6(false)
        {
            tracing::debug!(%e, "unable to make socket dual-stack");
        }
        socket.bind(&addr.into())?;
        let runtime =
            default_runtime().ok_or_else(|| io::Error::other("no async runtime found"))?;
        Self::new_with_abstract_socket(
            EndpointConfig::default(),
            None,
            runtime.wrap_udp_socket(socket.into())?,
            runtime,
        )
    }

    /// Returns relevant stats from this Endpoint
    pub fn stats(&self) -> EndpointStats {
        self.inner.state.lock().unwrap().stats
    }

    /// Helper to construct an endpoint for use with both incoming and outgoing connections
    ///
    /// Platform defaults for dual-stack sockets vary. For example, any socket bound to a wildcard
    /// IPv6 address on Windows will not by default be able to communicate with IPv4
    /// addresses. Portable applications should bind an address that matches the family they wish to
    /// communicate within.
    #[cfg(all(not(wasm_browser), any(feature = "aws-lc-rs", feature = "ring")))] // `EndpointConfig::default()` is only available with these
    pub fn server(config: ServerConfig, addr: SocketAddr) -> io::Result<Self> {
        let socket = std::net::UdpSocket::bind(addr)?;
        let runtime =
            default_runtime().ok_or_else(|| io::Error::other("no async runtime found"))?;
        Self::new_with_abstract_socket(
            EndpointConfig::default(),
            Some(config),
            runtime.wrap_udp_socket(socket)?,
            runtime,
        )
    }

    /// Share transient RX storage among Linux UDP clients using the Tokio
    /// socket implementation. There is no sharing of connections or keys.
    #[cfg(all(target_os = "linux", feature = "runtime-tokio"))]
    pub fn new_pooled_client(
        config: EndpointConfig,
        socket: std::net::UdpSocket,
        pool: &ReceiveBuffers,
    ) -> io::Result<Self> {
        let runtime = Arc::new(crate::TokioRuntime);
        let socket = runtime.wrap_udp_socket(socket)?;
        Self::new_inner(config, None, socket, runtime, Some(pool.clone()))
    }

    /// Construct an endpoint with arbitrary configuration and socket
    #[cfg(not(wasm_browser))]
    pub fn new(
        config: EndpointConfig,
        server_config: Option<ServerConfig>,
        socket: std::net::UdpSocket,
        runtime: Arc<dyn Runtime>,
    ) -> io::Result<Self> {
        let socket = runtime.wrap_udp_socket(socket)?;
        Self::new_with_abstract_socket(config, server_config, socket, runtime)
    }

    /// Construct an endpoint with arbitrary configuration and pre-constructed abstract socket
    ///
    /// Useful when `socket` has additional state (e.g. sidechannels) attached for which shared
    /// ownership is needed.
    pub fn new_with_abstract_socket(
        config: EndpointConfig,
        server_config: Option<ServerConfig>,
        socket: Arc<dyn AsyncUdpSocket>,
        runtime: Arc<dyn Runtime>,
    ) -> io::Result<Self> {
        Self::new_inner(
            config,
            server_config,
            socket,
            runtime,
            #[cfg(all(target_os = "linux", feature = "runtime-tokio"))]
            None,
        )
    }

    fn new_inner(
        config: EndpointConfig,
        server_config: Option<ServerConfig>,
        socket: Arc<dyn AsyncUdpSocket>,
        runtime: Arc<dyn Runtime>,
        #[cfg(all(target_os = "linux", feature = "runtime-tokio"))] pool: Option<ReceiveBuffers>,
    ) -> io::Result<Self> {
        let addr = socket.local_addr()?;
        let allow_mtud = !socket.may_fragment();
        let rc = EndpointRef::new(
            socket,
            proto::Endpoint::new(
                Arc::new(config),
                server_config.map(Arc::new),
                allow_mtud,
                None,
            ),
            addr.is_ipv6(),
            runtime.clone(),
            #[cfg(all(target_os = "linux", feature = "runtime-tokio"))]
            pool,
        );
        let driver = EndpointDriver(rc.clone());
        runtime.spawn(Box::pin(
            async {
                if let Err(e) = driver.await {
                    tracing::error!("I/O error: {}", e);
                }
            }
            .instrument(Span::current()),
        ));
        Ok(Self {
            inner: rc,
            default_client_config: None,
            runtime,
        })
    }

    /// Get the next incoming connection attempt from a client
    ///
    /// Yields [`Incoming`]s, or `None` if the endpoint is [`close`](Self::close)d. [`Incoming`]
    /// can be `await`ed to obtain the final [`Connection`](crate::Connection), or used to e.g.
    /// filter connection attempts or force address validation, or converted into an intermediate
    /// `Connecting` future which can be used to e.g. send 0.5-RTT data.
    pub fn accept(&self) -> Accept<'_> {
        Accept {
            endpoint: self,
            notify: self.inner.shared.incoming.notified(),
        }
    }

    /// Set the client configuration used by `connect`
    pub fn set_default_client_config(&mut self, config: ClientConfig) {
        self.default_client_config = Some(config);
    }

    /// Connect to a remote endpoint
    ///
    /// `server_name` must be covered by the certificate presented by the server. This prevents a
    /// connection from being intercepted by an attacker with a valid certificate for some other
    /// server.
    ///
    /// May fail immediately due to configuration errors, or in the future if the connection could
    /// not be established.
    pub fn connect(&self, addr: SocketAddr, server_name: &str) -> Result<Connecting, ConnectError> {
        let config = match &self.default_client_config {
            Some(config) => config.clone(),
            None => return Err(ConnectError::NoDefaultClientConfig),
        };

        self.connect_with(config, addr, server_name)
    }

    /// Connect to a remote endpoint using a custom configuration.
    ///
    /// See [`connect()`] for details.
    ///
    /// [`connect()`]: Endpoint::connect
    pub fn connect_with(
        &self,
        config: ClientConfig,
        addr: SocketAddr,
        server_name: &str,
    ) -> Result<Connecting, ConnectError> {
        let mut endpoint = self.inner.state.lock().unwrap();
        if endpoint.driver_lost || endpoint.recv_state.connections.close.is_some() {
            return Err(ConnectError::EndpointStopping);
        }
        if addr.is_ipv6() && !endpoint.ipv6 {
            return Err(ConnectError::InvalidRemoteAddress(addr));
        }
        let addr = if endpoint.ipv6 {
            SocketAddr::V6(ensure_ipv6(addr))
        } else {
            addr
        };

        let (ch, conn) = endpoint
            .inner
            .connect(self.runtime.now(), config, addr, server_name)?;

        let socket = endpoint.socket.clone();
        endpoint.stats.outgoing_handshakes += 1;
        Ok(endpoint
            .recv_state
            .connections
            .insert(ch, conn, socket, self.runtime.clone()))
    }

    /// Switch to a new UDP socket
    ///
    /// See [`Endpoint::rebind_abstract()`] for details.
    #[cfg(not(wasm_browser))]
    pub fn rebind(&self, socket: std::net::UdpSocket) -> io::Result<()> {
        self.rebind_abstract(self.runtime.wrap_udp_socket(socket)?)
    }

    /// Switch to a new UDP socket
    ///
    /// Allows the endpoint's address to be updated live, affecting all active connections. Incoming
    /// connections and connections to servers unreachable from the new address will be lost.
    ///
    /// On error, the old UDP socket is retained.
    pub fn rebind_abstract(&self, socket: Arc<dyn AsyncUdpSocket>) -> io::Result<()> {
        let addr = socket.local_addr()?;
        let mut inner = self.inner.state.lock().unwrap();
        let recv_buf_size = RecvState::buffer_size(socket.max_receive_segments(), &inner.inner);
        // A rebind may install an arbitrary AsyncUdpSocket. Stop sharing
        // before the replacement is visible and preserve the higher GRO limit.
        #[cfg(all(target_os = "linux", feature = "runtime-tokio"))]
        let recv_buf_size = match inner.recv_state.scratch.take() {
            Some((_, previous)) => previous.max(recv_buf_size),
            None => recv_buf_size,
        };
        if recv_buf_size > inner.recv_state.recv_buf.len() {
            inner.recv_state.recv_buf = vec![0; recv_buf_size].into_boxed_slice();
        }
        // Retain larger buffers while the previous socket can still deliver GRO trains.
        inner.prev_socket = Some(mem::replace(&mut inner.socket, socket));
        inner.ipv6 = addr.is_ipv6();

        // Update connection socket references
        for sender in inner.recv_state.connections.senders.values() {
            // Ignoring errors from dropped connections
            let _ = sender.send(ConnectionEvent::Rebind(inner.socket.clone()));
        }
        if let Some(driver) = inner.driver.take() {
            // Ensure the driver can register for wake-ups from the new socket
            driver.wake();
        }

        Ok(())
    }

    /// Replace the server configuration, affecting new incoming connections only
    ///
    /// Useful for e.g. refreshing TLS certificates without disrupting existing connections.
    pub fn set_server_config(&self, server_config: Option<ServerConfig>) {
        self.inner
            .state
            .lock()
            .unwrap()
            .inner
            .set_server_config(server_config.map(Arc::new))
    }

    /// Get the local `SocketAddr` the underlying socket is bound to
    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.inner.state.lock().unwrap().socket.local_addr()
    }

    /// Get the number of connections that are currently open
    pub fn open_connections(&self) -> usize {
        self.inner.state.lock().unwrap().inner.open_connections()
    }

    /// Close all of this endpoint's connections immediately and cease accepting new connections.
    ///
    /// Incoming connection attempts that have not yet been returned by [`accept()`] are refused.
    ///
    /// See [`Connection::close()`] for details.
    ///
    /// [`accept()`]: Endpoint::accept
    /// [`Connection::close()`]: crate::Connection::close
    pub fn close(&self, error_code: VarInt, reason: &[u8]) {
        let reason = Bytes::copy_from_slice(reason);
        let mut endpoint = self.inner.state.lock().unwrap();
        endpoint.recv_state.connections.close = Some((error_code, reason.clone()));
        for sender in endpoint.recv_state.connections.senders.values() {
            // Ignoring errors from dropped connections
            let _ = sender.send(ConnectionEvent::Close {
                error_code,
                reason: reason.clone(),
            });
        }
        while let Some(incoming) = endpoint.recv_state.incoming.pop_front() {
            endpoint.refuse(incoming);
        }
        self.inner.shared.incoming.notify_waiters();
    }

    /// Wait for all connections on the endpoint to be cleanly shut down
    ///
    /// Waiting for this condition before exiting ensures that a good-faith effort is made to notify
    /// peers of recent connection closes, whereas exiting immediately could force them to wait out
    /// the idle timeout period.
    ///
    /// Does not proactively close existing connections or cause incoming connections to be
    /// rejected. Consider calling [`close()`] if that is desired.
    ///
    /// [`close()`]: Endpoint::close
    pub async fn wait_idle(&self) {
        loop {
            {
                let endpoint = &mut *self.inner.state.lock().unwrap();
                if endpoint.recv_state.connections.is_empty() {
                    break;
                }
                // Construct future while lock is held to avoid race
                self.inner.shared.idle.notified()
            }
            .await;
        }
    }

    #[cfg(all(test, any(feature = "rustls-aws-lc-rs", feature = "rustls-ring")))]
    pub(crate) fn incoming_len(&self) -> usize {
        self.inner.state.lock().unwrap().recv_state.incoming.len()
    }
}

/// Statistics on [Endpoint] activity
#[non_exhaustive]
#[derive(Debug, Default, Copy, Clone)]
pub struct EndpointStats {
    /// Cummulative number of Quic handshakes accepted by this [Endpoint]
    pub accepted_handshakes: u64,
    /// Cummulative number of Quic handshakees sent from this [Endpoint]
    pub outgoing_handshakes: u64,
    /// Cummulative number of Quic handshakes refused on this [Endpoint]
    pub refused_handshakes: u64,
    /// Cummulative number of Quic handshakes ignored on this [Endpoint]
    pub ignored_handshakes: u64,
}

/// A future that drives IO on an endpoint
///
/// This task functions as the switch point between the UDP socket object and the
/// `Endpoint` responsible for routing datagrams to their owning `Connection`.
/// In order to do so, it also facilitates the exchange of different types of events
/// flowing between the `Endpoint` and the tasks managing `Connection`s. As such,
/// running this task is necessary to keep the endpoint's connections running.
///
/// `EndpointDriver` futures terminate when all clones of the `Endpoint` have been dropped, or when
/// an I/O error occurs.
#[must_use = "endpoint drivers must be spawned for I/O to occur"]
#[derive(Debug)]
pub(crate) struct EndpointDriver(pub(crate) EndpointRef);

impl Future for EndpointDriver {
    type Output = Result<(), io::Error>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context) -> Poll<Self::Output> {
        let timing =
            tracing::enabled!(target: "quinn::setup",tracing::Level::DEBUG).then(Instant::now);
        let mut endpoint = self.0.state.lock().unwrap();
        let acquired = timing.map(|_| Instant::now());
        if endpoint.driver.is_none() {
            endpoint.driver = Some(cx.waker().clone());
        }

        let mut keep_going = false;
        keep_going |= endpoint.drive_recv(cx)?;
        keep_going |= endpoint.handle_events(cx, &self.0.shared);

        if !endpoint.recv_state.incoming.is_empty() {
            self.0.shared.incoming.notify_waiters();
        }
        let backlog = endpoint.recv_state.incoming.len();

        if self.0.shared.ref_count.load(Ordering::Relaxed) == 0
            && endpoint.recv_state.connections.is_empty()
        {
            Poll::Ready(Ok(()))
        } else {
            drop(endpoint);
            if let Some((start, acquired)) = timing.zip(acquired) {
                let wait = acquired.duration_since(start).as_micros() as u64;
                let poll = acquired.elapsed().as_micros() as u64;
                if wait >= 1000 || poll >= 1000 || backlog > 16 {
                    tracing::debug!(target:"quinn::setup", lock_us=wait,poll_us=poll,backlog,"endpoint poll");
                }
            }
            // If there is more work to do schedule the endpoint task again.
            // `wake_by_ref()` is called outside the lock to minimize
            // lock contention on a multithreaded runtime.
            if keep_going {
                cx.waker().wake_by_ref();
            }
            Poll::Pending
        }
    }
}

impl Drop for EndpointDriver {
    fn drop(&mut self) {
        let mut endpoint = self.0.state.lock().unwrap();
        endpoint.driver_lost = true;
        self.0.shared.incoming.notify_waiters();
        // Drop all outgoing channels, signaling the termination of the endpoint to the associated
        // connections.
        endpoint.recv_state.connections.senders.clear();
        self.0.shared.idle.notify_waiters();
    }
}

#[derive(Debug)]
pub(crate) struct EndpointInner {
    pub(crate) state: Mutex<State>,
    pub(crate) shared: Shared,
}

impl EndpointInner {
    pub(crate) fn accept(
        &self,
        incoming: proto::Incoming,
        server_config: Option<Arc<ServerConfig>>,
    ) -> Result<Connecting, ConnectionError> {
        let timing =
            tracing::enabled!(target:"quinn::setup",tracing::Level::DEBUG).then(Instant::now);
        let mut state = self.state.lock().unwrap();
        // A task can hold a dequeued Initial past terminal receive failure.
        // Never install a sender that no endpoint driver can drain.
        if state.driver_lost {
            state.stats.ignored_handshakes += 1;
            state.inner.ignore(incoming);
            return Err(ConnectionError::LocallyClosed);
        }
        let acquired = timing.map(|_| Instant::now());
        let mut response_buffer = Vec::new();
        let now = state.runtime.now();
        let result = match state
            .inner
            .accept(incoming, now, &mut response_buffer, server_config)
        {
            Ok((handle, conn)) => {
                state.stats.accepted_handshakes += 1;
                let socket = state.socket.clone();
                let runtime = state.runtime.clone();
                Ok(state
                    .recv_state
                    .connections
                    .insert(handle, conn, socket, runtime))
            }
            Err(error) => {
                if let Some(transmit) = error.response {
                    respond(transmit, &response_buffer, &*state.socket);
                }
                Err(error.cause)
            }
        };
        drop(state);
        if let Some((start, acquired)) = timing.zip(acquired) {
            tracing::debug!(target:"quinn::setup",lock_us=acquired.duration_since(start).as_micros() as u64,hold_us=acquired.elapsed().as_micros() as u64,"accept initial");
        }
        result
    }

    pub(crate) fn refuse(&self, incoming: proto::Incoming) {
        let mut state = self.state.lock().unwrap();
        state.refuse(incoming);
    }

    pub(crate) fn retry(&self, incoming: proto::Incoming) -> Result<(), proto::RetryError> {
        let mut state = self.state.lock().unwrap();
        let mut response_buffer = Vec::new();
        let transmit = state.inner.retry(incoming, &mut response_buffer)?;
        respond(transmit, &response_buffer, &*state.socket);
        Ok(())
    }

    pub(crate) fn ignore(&self, incoming: proto::Incoming) {
        let mut state = self.state.lock().unwrap();
        state.stats.ignored_handshakes += 1;
        state.inner.ignore(incoming);
    }
}

#[derive(Debug)]
pub(crate) struct State {
    socket: Arc<dyn AsyncUdpSocket>,
    /// During an active migration, abandoned_socket receives traffic
    /// until the first packet arrives on the new socket.
    prev_socket: Option<Arc<dyn AsyncUdpSocket>>,
    inner: proto::Endpoint,
    recv_state: RecvState,
    driver: Option<Waker>,
    ipv6: bool,
    events: mpsc::UnboundedReceiver<(ConnectionHandle, EndpointEvent)>,
    driver_lost: bool,
    runtime: Arc<dyn Runtime>,
    stats: EndpointStats,
}

#[derive(Debug)]
pub(crate) struct Shared {
    incoming: Notify,
    idle: Notify,
    /// Number of live handles that can be used to initiate or handle I/O; excludes the driver
    ref_count: AtomicUsize,
}

impl State {
    fn refuse(&mut self, incoming: proto::Incoming) {
        self.stats.refused_handshakes += 1;
        let mut response_buffer = Vec::new();
        let transmit = self.inner.refuse(incoming, &mut response_buffer);
        respond(transmit, &response_buffer, &*self.socket);
    }

    fn drive_recv(&mut self, cx: &mut Context) -> Result<bool, io::Error> {
        let get_time = || self.runtime.now();
        self.recv_state.recv_limiter.start_cycle(get_time);
        let mut retry_previous = false;
        if let Some(socket) = &self.prev_socket {
            // A receive budget yield or a transient error ends the poll
            // before Pending can register another socket wakeup.
            match self
                .recv_state
                .poll_socket(cx, &mut self.inner, &**socket, &*self.runtime)
            {
                Ok(progress) => retry_previous = progress.keep_going,
                Err(_) => self.prev_socket = None,
            }
        }
        let poll_res =
            self.recv_state
                .poll_socket(cx, &mut self.inner, &*self.socket, &*self.runtime);
        self.recv_state.recv_limiter.finish_cycle(get_time);
        let poll_res = poll_res?;
        if poll_res.received_connection_packet {
            // Traffic has arrived on self.socket, therefore there is no need for the abandoned
            // one anymore. TODO: Account for multiple outgoing connections.
            self.prev_socket = None;
        }
        Ok(poll_res.keep_going || (retry_previous && self.prev_socket.is_some()))
    }

    fn handle_events(&mut self, cx: &mut Context, shared: &Shared) -> bool {
        for _ in 0..IO_LOOP_BOUND {
            let (ch, event) = match self.events.poll_recv(cx) {
                Poll::Ready(Some(x)) => x,
                Poll::Ready(None) => unreachable!("EndpointInner owns one sender"),
                Poll::Pending => {
                    return false;
                }
            };

            if event.is_drained() {
                self.recv_state.connections.senders.remove(&ch);
                if self.recv_state.connections.is_empty() {
                    shared.idle.notify_waiters();
                }
            }
            let Some(event) = self.inner.handle_event(ch, event) else {
                continue;
            };
            // Ignoring errors from dropped connections that haven't yet been cleaned up
            let _ = self
                .recv_state
                .connections
                .senders
                .get_mut(&ch)
                .unwrap()
                .send(ConnectionEvent::Proto(event));
        }

        true
    }
}

impl Drop for State {
    fn drop(&mut self) {
        for incoming in self.recv_state.incoming.drain(..) {
            self.inner.ignore(incoming);
        }
    }
}

fn respond(transmit: proto::Transmit, response_buffer: &[u8], socket: &dyn AsyncUdpSocket) {
    // Send if there's kernel buffer space; otherwise, drop it
    //
    // As an endpoint-generated packet, we know this is an
    // immediate, stateless response to an unconnected peer,
    // one of:
    //
    // - A version negotiation response due to an unknown version
    // - A `CLOSE` due to a malformed or unwanted connection attempt
    // - A stateless reset due to an unrecognized connection
    // - A `Retry` packet due to a connection attempt when
    //   `use_retry` is set
    //
    // In each case, a well-behaved peer can be trusted to retry a
    // few times, which is guaranteed to produce the same response
    // from us. Repeated failures might at worst cause a peer's new
    // connection attempt to time out, which is acceptable if we're
    // under such heavy load that there's never room for this code
    // to transmit. This is morally equivalent to the packet getting
    // lost due to congestion further along the link, which
    // similarly relies on peer retries for recovery.
    _ = socket.try_send(&udp_transmit(&transmit, &response_buffer[..transmit.size]));
}

#[inline]
fn proto_ecn(ecn: udp::EcnCodepoint) -> proto::EcnCodepoint {
    match ecn {
        udp::EcnCodepoint::Ect0 => proto::EcnCodepoint::Ect0,
        udp::EcnCodepoint::Ect1 => proto::EcnCodepoint::Ect1,
        udp::EcnCodepoint::Ce => proto::EcnCodepoint::Ce,
    }
}

#[derive(Debug)]
struct ConnectionSet {
    /// Senders for communicating with the endpoint's connections
    senders: FxHashMap<ConnectionHandle, mpsc::UnboundedSender<ConnectionEvent>>,
    /// Stored to give out clones to new ConnectionInners
    sender: mpsc::UnboundedSender<(ConnectionHandle, EndpointEvent)>,
    /// Set if the endpoint has been manually closed
    close: Option<(VarInt, Bytes)>,
}

impl ConnectionSet {
    fn insert(
        &mut self,
        handle: ConnectionHandle,
        conn: proto::Connection,
        socket: Arc<dyn AsyncUdpSocket>,
        runtime: Arc<dyn Runtime>,
    ) -> Connecting {
        let (send, recv) = mpsc::unbounded_channel();
        if let Some((error_code, ref reason)) = self.close {
            send.send(ConnectionEvent::Close {
                error_code,
                reason: reason.clone(),
            })
            .unwrap();
        }
        self.senders.insert(handle, send);
        Connecting::new(handle, conn, self.sender.clone(), recv, socket, runtime)
    }

    fn is_empty(&self) -> bool {
        self.senders.is_empty()
    }
}

fn ensure_ipv6(x: SocketAddr) -> SocketAddrV6 {
    match x {
        SocketAddr::V6(x) => x,
        SocketAddr::V4(x) => SocketAddrV6::new(x.ip().to_ipv6_mapped(), x.port(), 0, 0),
    }
}

pin_project! {
    /// Future produced by [`Endpoint::accept`]
    pub struct Accept<'a> {
        endpoint: &'a Endpoint,
        #[pin]
        notify: Notified<'a>,
    }
}

impl Future for Accept<'_> {
    type Output = Option<Incoming>;
    fn poll(self: Pin<&mut Self>, ctx: &mut Context<'_>) -> Poll<Self::Output> {
        let mut this = self.project();
        let mut endpoint = this.endpoint.inner.state.lock().unwrap();
        if endpoint.driver_lost {
            return Poll::Ready(None);
        }
        if let Some(incoming) = endpoint.recv_state.incoming.pop_front() {
            // Release the mutex lock on endpoint so cloning it doesn't deadlock
            drop(endpoint);
            let incoming = Incoming::new(incoming, this.endpoint.inner.clone());
            return Poll::Ready(Some(incoming));
        }
        if endpoint.recv_state.connections.close.is_some() {
            return Poll::Ready(None);
        }
        loop {
            match this.notify.as_mut().poll(ctx) {
                // `state` lock ensures we didn't race with readiness
                Poll::Pending => return Poll::Pending,
                // Spurious wakeup, get a new future
                Poll::Ready(()) => this
                    .notify
                    .set(this.endpoint.inner.shared.incoming.notified()),
            }
        }
    }
}

#[derive(Debug)]
pub(crate) struct EndpointRef(Arc<EndpointInner>);

impl EndpointRef {
    pub(crate) fn new(
        socket: Arc<dyn AsyncUdpSocket>,
        inner: proto::Endpoint,
        ipv6: bool,
        runtime: Arc<dyn Runtime>,
        #[cfg(all(target_os = "linux", feature = "runtime-tokio"))] pool: Option<ReceiveBuffers>,
    ) -> Self {
        let (sender, events) = mpsc::unbounded_channel();
        let recv_state = RecvState::new(
            sender,
            socket.max_receive_segments(),
            &inner,
            #[cfg(all(target_os = "linux", feature = "runtime-tokio"))]
            pool,
        );
        Self(Arc::new(EndpointInner {
            shared: Shared {
                incoming: Notify::new(),
                idle: Notify::new(),
                ref_count: AtomicUsize::new(0),
            },
            state: Mutex::new(State {
                socket,
                prev_socket: None,
                inner,
                ipv6,
                events,
                driver: None,
                driver_lost: false,
                recv_state,
                runtime,
                stats: EndpointStats::default(),
            }),
        }))
    }
}

impl Clone for EndpointRef {
    fn clone(&self) -> Self {
        self.0.shared.ref_count.fetch_add(1, Ordering::Relaxed);
        Self(self.0.clone())
    }
}

impl Drop for EndpointRef {
    fn drop(&mut self) {
        if self.shared.ref_count.fetch_sub(1, Ordering::Relaxed) > 1 {
            return;
        }

        let endpoint = &mut *self.0.state.lock().unwrap();
        // If the driver is about to be on its own, ensure it can shut down if the last
        // connection is gone.
        if let Some(task) = endpoint.driver.take() {
            task.wake();
        }
    }
}

impl std::ops::Deref for EndpointRef {
    type Target = EndpointInner;
    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

/// State directly involved in handling incoming packets
struct RecvState {
    incoming: VecDeque<proto::Incoming>,
    connections: ConnectionSet,
    recv_buf: Box<[u8]>,
    #[cfg(all(target_os = "linux", feature = "runtime-tokio"))]
    scratch: Option<(ReceiveBuffers, usize)>,
    recv_limiter: WorkLimiter,
}

impl RecvState {
    fn buffer_size(max_receive_segments: usize, endpoint: &proto::Endpoint) -> usize {
        endpoint.config().get_max_udp_payload_size().min(64 * 1024) as usize
            * max_receive_segments
            * BATCH_SIZE
    }

    fn new(
        sender: mpsc::UnboundedSender<(ConnectionHandle, EndpointEvent)>,
        max_receive_segments: usize,
        endpoint: &proto::Endpoint,
        #[cfg(all(target_os = "linux", feature = "runtime-tokio"))] pool: Option<ReceiveBuffers>,
    ) -> Self {
        let bytes = Self::buffer_size(max_receive_segments, endpoint);
        // Decide before memory is allocated and before the first poll. An
        // unsupported size keeps full private storage, exactly as before.
        #[cfg(all(target_os = "linux", feature = "runtime-tokio"))]
        let scratch = pool
            .filter(|_| bytes > 0 && bytes <= ReceiveBuffers::MAX_BYTES)
            .map(|p| (p, bytes));
        #[cfg(all(target_os = "linux", feature = "runtime-tokio"))]
        let bytes = if scratch.is_some() { 0 } else { bytes };
        let recv_buf = vec![0; bytes];
        Self {
            connections: ConnectionSet {
                senders: FxHashMap::default(),
                sender,
                close: None,
            },
            incoming: VecDeque::new(),
            recv_buf: recv_buf.into(),
            #[cfg(all(target_os = "linux", feature = "runtime-tokio"))]
            scratch,
            recv_limiter: WorkLimiter::new(RECV_TIME_BOUND),
        }
    }

    fn poll_socket(
        &mut self,
        cx: &mut Context,
        endpoint: &mut proto::Endpoint,
        socket: &dyn AsyncUdpSocket,
        runtime: &dyn Runtime,
    ) -> Result<PollProgress, io::Error> {
        let mut received_connection_packet = false;
        // No borrow of scratch memory escapes this synchronous call.
        // Each message is still copied into owned BytesMut before dispatch.
        #[cfg(all(target_os = "linux", feature = "runtime-tokio"))]
        let mut lease = self.scratch.as_ref().map(|(pool, len)| pool.get(*len));
        #[cfg(all(target_os = "linux", feature = "runtime-tokio"))]
        let scratch = match &mut lease {
            Some(b) => &mut b.bytes,
            None => &mut self.recv_buf,
        };
        #[cfg(not(all(target_os = "linux", feature = "runtime-tokio")))]
        let scratch = &mut self.recv_buf;
        let mut metas = [RecvMeta::default(); BATCH_SIZE];
        let mut iovs: [IoSliceMut; BATCH_SIZE] = {
            let unit = scratch.len() / BATCH_SIZE;
            let mut bufs = scratch.chunks_mut(unit).map(IoSliceMut::new);

            // expect() safe as self.recv_buf is chunked into BATCH_SIZE items
            // and iovs will be of size BATCH_SIZE, thus from_fn is called
            // exactly BATCH_SIZE times.
            std::array::from_fn(|_| bufs.next().expect("BATCH_SIZE elements"))
        };
        loop {
            #[cfg(target_os = "linux")]
            let mut ready = None;
            #[cfg(target_os = "linux")]
            let result = match socket.poll_prepared(cx) {
                Some(Poll::Ready(Ok(packets))) => {
                    let count = packets.len();
                    if !(1..=BATCH_SIZE).contains(&count) {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "invalid prepared UDP batch size",
                        ));
                    }
                    ready = Some(packets.into_iter());
                    Poll::Ready(Ok(count))
                }
                Some(Poll::Ready(Err(e))) => Poll::Ready(Err(e)),
                Some(Poll::Pending) => Poll::Pending,
                None => socket.poll_recv(cx, &mut iovs, &mut metas),
            };
            #[cfg(not(target_os = "linux"))]
            let result = socket.poll_recv(cx, &mut iovs, &mut metas);
            match result {
                Poll::Ready(Ok(msgs)) => {
                    // A drive can drain several batches while a connection
                    // sends more packets on another worker. A later ACK may
                    // refer to a send after the start of this drive.
                    let now = runtime.now();
                    self.recv_limiter.record_work(msgs);
                    for (meta, buf) in metas.iter().zip(iovs.iter()).take(msgs) {
                        #[cfg(target_os = "linux")]
                        let (meta, mut data) = if let Some(iter) = ready.as_mut() {
                            iter.next().expect("count checked above")
                        } else {
                            (*meta, BytesMut::from(&buf[..meta.len]))
                        };
                        #[cfg(not(target_os = "linux"))]
                        let mut data: BytesMut = buf[0..meta.len].into();
                        if meta.len != data.len() || (meta.stride == 0 && !data.is_empty()) {
                            return Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                "inconsistent UDP receive metadata",
                            ));
                        }
                        while !data.is_empty() {
                            let buf = data.split_to(meta.stride.min(data.len()));
                            let mut response_buffer = Vec::new();
                            match endpoint.handle(
                                now,
                                meta.addr,
                                meta.dst_ip,
                                meta.ecn.map(proto_ecn),
                                buf,
                                &mut response_buffer,
                            ) {
                                Some(DatagramEvent::NewConnection(incoming)) => {
                                    if self.connections.close.is_none() {
                                        self.incoming.push_back(incoming);
                                    } else {
                                        let transmit =
                                            endpoint.refuse(incoming, &mut response_buffer);
                                        respond(transmit, &response_buffer, socket);
                                    }
                                }
                                Some(DatagramEvent::ConnectionEvent(handle, event)) => {
                                    // Ignoring errors from dropped connections that haven't yet been cleaned up
                                    received_connection_packet = true;
                                    let _ = self
                                        .connections
                                        .senders
                                        .get_mut(&handle)
                                        .unwrap()
                                        .send(ConnectionEvent::Proto(event));
                                }
                                Some(DatagramEvent::Response(transmit)) => {
                                    respond(transmit, &response_buffer, socket);
                                }
                                None => {}
                            }
                        }
                    }
                }
                Poll::Pending => {
                    return Ok(PollProgress {
                        received_connection_packet,
                        keep_going: false,
                    });
                }
                // Ignore ECONNRESET as it's undefined in QUIC and may be injected by an
                // attacker
                Poll::Ready(Err(ref e))
                    if matches!(
                        e.kind(),
                        io::ErrorKind::ConnectionReset | io::ErrorKind::Interrupted
                    ) =>
                {
                    // Yield the driver lock even on a stream of soft errors.
                    return Ok(PollProgress {
                        received_connection_packet,
                        keep_going: true,
                    });
                }
                Poll::Ready(Err(e)) => {
                    return Err(e);
                }
            }
            if !self.recv_limiter.allow_work(|| runtime.now()) {
                return Ok(PollProgress {
                    received_connection_packet,
                    keep_going: true,
                });
            }
        }
    }
}

impl fmt::Debug for RecvState {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.debug_struct("RecvState")
            .field("incoming", &self.incoming)
            .field("connections", &self.connections)
            // recv_buf too large
            .field("recv_limiter", &self.recv_limiter)
            .finish_non_exhaustive()
    }
}

#[derive(Default)]
struct PollProgress {
    /// Whether a datagram was routed to an existing connection
    received_connection_packet: bool,
    /// Whether datagram handling was interrupted early by the work limiter for fairness
    keep_going: bool,
}

// This is storage for one synchronous poll_recv, not for queued messages.
// Do not expose it to custom socket implementations or across upload groups.
#[cfg(all(target_os = "linux", feature = "runtime-tokio"))]
/// Bounded, opt-in cache of non-escaping receive buffers for one client group.
#[derive(Default, Clone)]
pub struct ReceiveBuffers(Arc<ReceiveFree>);

#[cfg(all(target_os = "linux", feature = "runtime-tokio"))]
#[derive(Default)]
struct ReceiveFree {
    slots: std::sync::Mutex<Vec<Box<[u8]>>>,
}

#[cfg(all(target_os = "linux", feature = "runtime-tokio"))]
struct ReceiveLoan<'a> {
    owner: &'a ReceiveBuffers,
    bytes: Box<[u8]>,
}

#[cfg(all(target_os = "linux", feature = "runtime-tokio"))]
impl ReceiveBuffers {
    const MAX_CACHED: usize = 8;
    const MAX_BYTES: usize = 4 * 1024 * 1024;
    fn get(&self, len: usize) -> ReceiveLoan<'_> {
        // Unlock before both allocation and polling the OS. An empty
        // cache never makes an endpoint depend on another reader's wake.
        let spare = {
            let mut list = self.0.slots.lock().unwrap();
            list.iter()
                .rposition(|b| b.len() == len)
                .map(|pos| list.swap_remove(pos))
        };
        ReceiveLoan {
            owner: self,
            bytes: spare.unwrap_or_else(|| vec![0; len].into_boxed_slice()),
        }
    }
}
#[cfg(all(target_os = "linux", feature = "runtime-tokio"))]
impl Drop for ReceiveLoan<'_> {
    fn drop(&mut self) {
        if self.bytes.len() > ReceiveBuffers::MAX_BYTES {
            return;
        }
        let mut list = self.owner.0.slots.lock().unwrap();
        if list.len() < ReceiveBuffers::MAX_CACHED {
            list.push(std::mem::take(&mut self.bytes));
        }
    }
}

#[cfg(all(test, target_os = "linux", feature = "runtime-tokio"))]
mod receive_pool_tests {
    use super::*;
    #[test]
    fn held_loans_are_disjoint_and_an_empty_cache_never_waits() {
        let pool = ReceiveBuffers::default();
        let other = ReceiveBuffers::default();
        let mut owned: Vec<_> = (0..23).map(|_| pool.get(4096)).collect();
        for (i, item) in owned.iter_mut().enumerate() {
            item.bytes.fill(i as u8 + 1);
        }
        for (i, item) in owned.iter().enumerate() {
            assert!(item.bytes.iter().all(|n| *n == i as u8 + 1));
        }
        drop(owned);
        assert!(other.0.slots.lock().unwrap().is_empty());
        assert_eq!(pool.0.slots.lock().unwrap().len(), 8);
        let same = pool.get(4096);
        assert_eq!(pool.0.slots.lock().unwrap().len(), 7);
        let changed = pool.get(8192);
        assert_eq!(changed.bytes.len(), 8192);
        assert_eq!(pool.0.slots.lock().unwrap().len(), 7);
        drop((same, changed));
        assert_eq!(pool.0.slots.lock().unwrap().len(), 8);
    }

    #[tokio::test]
    async fn private_storage_returns_before_rebind() {
        let pool = ReceiveBuffers::default();
        let socket = || std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let ep = Endpoint::new_pooled_client(EndpointConfig::default(), socket(), &pool).unwrap();
        let required = {
            let state = ep.inner.state.lock().unwrap();
            assert!(state.recv_state.recv_buf.is_empty());
            state.recv_state.scratch.as_ref().unwrap().1
        };
        ep.rebind(socket()).unwrap();
        let state = ep.inner.state.lock().unwrap();
        assert!(state.recv_state.scratch.is_none());
        assert!(state.recv_state.recv_buf.len() >= required);
    }
}
