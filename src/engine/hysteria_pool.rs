use crate::{
    config::Outbound,
    platform::{Egress, NetworkPath},
    resolve::Context,
    wire::invalid,
};
use futures_util::future::{BoxFuture, FutureExt, Shared};
use hopium_hysteria2::{Client, ClientConfig, CongestionControl, Stream, TcpReservation};
use std::{
    io,
    net::SocketAddr,
    sync::{
        Arc, Mutex, OnceLock, Weak,
        atomic::{AtomicU64, Ordering},
    },
};
use tokio::time::{Duration, Instant, timeout};
use tokio_util::sync::CancellationToken;

const MAX_SESSIONS: usize = 4;
// A just-closed authentication stream can return credit a little later.
const CREDIT_GRACE: Duration = Duration::from_millis(10);
const BLOCKED_EXPANSION_TIMEOUT: Duration = Duration::from_secs(3);
const EXPANSION_BACKOFF: Duration = Duration::from_secs(5);
const SPARE_IDLE: Duration = Duration::from_secs(10);

type Candidate = (SocketAddr, NetworkPath);
type Dial = Shared<BoxFuture<'static, Result<Arc<Entry>, Arc<io::Error>>>>;
struct Entry {
    route: Candidate,
    client: Client,
    // Optional TCP siblings belong to this authenticated route. Replacing
    // the primary never publishes a late result on the new route.
    parallel: OnceLock<Arc<Mutex<Parallel>>>,
}

#[derive(Default)]
struct Parallel {
    clients: Vec<Client>,
    // Only confirmed credit waiters own this slot. A caller still in its
    // grace period must retain a sibling dial another waiter has started.
    opening: Weak<Growth>,
    retry_at: Option<Instant>,
    keep_until: Option<Instant>,
    cleanup: Option<tokio::task::JoinHandle<()>>,
}

impl Drop for Parallel {
    fn drop(&mut self) {
        if let Some(cleanup) = self.cleanup.take() {
            cleanup.abort();
        }
    }
}

impl Parallel {
    // QUIC keepalives outlive an application burst. Keep one weakly owned
    // timer per expanded route and never retire a live or borrowed handle.
    fn trim_when_idle(&mut self, shared: &Arc<Mutex<Self>>) {
        let until = Instant::now() + SPARE_IDLE;
        self.keep_until = Some(until);
        if self.cleanup.is_some() {
            return;
        }
        let weak = Arc::downgrade(shared);
        self.cleanup = Some(tokio::spawn(async move {
            let mut next = until;
            loop {
                tokio::time::sleep_until(next).await;
                let Some(shared) = weak.upgrade() else { return };
                let mut set = shared.lock().unwrap();
                let now = Instant::now();
                if let Some(at) = set.keep_until
                    && at > now
                {
                    next = at;
                    continue;
                }
                set.clients.retain(|client| !client.is_unused());
                if set.clients.is_empty() {
                    set.cleanup = None;
                    return;
                }
                next = now + SPARE_IDLE;
            }
        }));
    }

    /// Snapshot occupancy once. A concurrent close may change the next
    /// selection, but cannot change the comparator midway through sorting.
    fn ordered(&mut self, primary: &Client) -> Vec<Client> {
        self.clients.retain(|client| !client.is_closed());
        if self.clients.is_empty() {
            return Vec::new();
        }
        let mut order = [(0, primary); MAX_SESSIONS];
        let count = self.clients.len() + 1;
        for (slot, client) in order
            .iter_mut()
            .zip(std::iter::once(primary).chain(&self.clients))
        {
            *slot = (client.active_tcp_streams(), client);
        }
        let order = &mut order[..count];
        order.sort_by_key(|(active, _)| *active);
        order.iter().map(|(_, client)| (*client).clone()).collect()
    }
}
type Growth = OnceLock<Dial>;

struct Flight {
    // Canonicalized only for comparison; dialing retains resolver preference.
    key: Vec<Candidate>,
    dial: Dial,
}
#[derive(Default)]
struct State {
    generation: u64,
    current: Option<Arc<Entry>>,
    opening: Weak<Flight>,
}

/// One primary for UDP and sequential TCP. Old streams own their transport.
/// Only callers own an outstanding handshake; cancelling the last waiter
/// releases its sockets without leaving an unpolled future inside the pool.
pub(super) struct Pool {
    config: ClientConfig,
    requests: AtomicU64,
    stop: CancellationToken,
    state: Mutex<State>,
}

impl Pool {
    pub fn new(config: ClientConfig) -> Self {
        Self {
            config,
            requests: AtomicU64::new(1),
            stop: CancellationToken::new(),
            state: Mutex::default(),
        }
    }

    pub fn clear(&self) {
        self.stop.cancel();
        let mut state = self.state.lock().unwrap();
        state.current = None;
        state.opening = Weak::new();
    }

    pub async fn acquire(
        &self,
        ctx: &Context,
        out: &Outbound,
        until: Instant,
    ) -> io::Result<Client> {
        Ok(self.primary(ctx, out, until).await?.client.clone())
    }

    async fn primary(
        &self,
        ctx: &Context,
        out: &Outbound,
        until: Instant,
    ) -> io::Result<Arc<Entry>> {
        let generation = self.requests.fetch_add(1, Ordering::Relaxed);
        let ips = ctx.endpoint_ips(out).await?;
        let egress = ctx.snapshot.egress;
        let peers = ips
            .iter()
            .map(|&ip| SocketAddr::new(ip, out.server_port))
            .collect();
        let routes = egress.udp_paths(peers).await?;
        let flight = {
            let mut state = self.state.lock().unwrap();
            if self.stop.is_cancelled() {
                return Err(invalid("Hysteria2 pool stopped"));
            }
            if let Some(entry) = &state.current
                && !entry.client.is_closed()
                && routes.contains(&entry.route)
            {
                let client = entry.clone();
                state.generation = state.generation.max(generation);
                return Ok(client);
            }
            // The common case reuses the authenticated route without
            // allocating or sorting a second list of candidates.
            let mut key = routes.clone();
            key.sort_unstable();
            key.dedup();
            let flight = state
                .opening
                .upgrade()
                .filter(|f| f.key == key)
                .unwrap_or_else(|| self.start(key, egress, routes, until));
            if generation >= state.generation {
                state.generation = generation;
                state.current = None;
                state.opening = Arc::downgrade(&flight);
            }
            flight
        };
        let entry = flight
            .dial
            .clone()
            .await
            .map_err(|e| io::Error::new(e.kind(), e))?;
        let mut state = self.state.lock().unwrap();
        if self.stop.is_cancelled() {
            return Err(invalid("Hysteria2 pool stopped"));
        }
        // A superseded handshake completes for its own waiting callers only.
        if state.opening.ptr_eq(&Arc::downgrade(&flight)) {
            state.current = Some(entry.clone());
        }
        Ok(entry)
    }

    pub async fn open_tcp(
        &self,
        ctx: &Context,
        out: &Outbound,
        destination: &str,
        fast_open: bool,
        until: Instant,
    ) -> io::Result<Stream> {
        let mut can_reconnect = true;
        let reservation = loop {
            let entry =
                hopium_hysteria2::diagnostics::stage("client.pool", self.primary(ctx, out, until))
                    .await?;
            let select = async {
                if out.allow_hy_tcp_pool(ctx.snapshot.cfg.optimisation)
                    && matches!(entry.client.congestion_control(), CongestionControl::Bbr(_))
                {
                    hopium_hysteria2::diagnostics::stage(
                        "client.credit",
                        self.reserve(&entry, ctx.snapshot.egress),
                    )
                    .await
                } else {
                    hopium_hysteria2::diagnostics::stage(
                        "client.activity",
                        entry.client.check_after_idle(),
                    )
                    .await?;
                    Client::reserve_tcp_on_any(std::slice::from_ref(&entry.client)).await
                }
            };
            let result = tokio::select! {
                biased;
                _ = self.stop.cancelled()=>return Err(invalid("Hysteria2 pool stopped")),
                result=select=>result,
            };
            match result {
                Err(_) if can_reconnect && entry.client.is_closed() => {
                    // All waiters retry through the same admission policy. A
                    // fresh primary alone may not fit the outstanding burst.
                    can_reconnect = false;
                }
                r => break r?,
            }
        };
        // Once a lane is selected, never repeat its destination request.
        reservation.open(destination, fast_open).await
    }

    async fn reserve(&self, primary: &Entry, egress: Egress) -> io::Result<TcpReservation> {
        'choose: loop {
            // Keep the slot across activity completions. A second verified
            // lane can also be out of credit. Dropping the last waiting
            // reservation cancels any in-progress dial without a task.
            let mut growth = None;
            if self.stop.is_cancelled() {
                return Err(invalid("Hysteria2 pool stopped"));
            }
            // Keep the uncontended path allocation-free, including the first
            // request. An expansion is only polled if all QUIC opens block.
            let (extra, can_grow, retry_at) = if let Some(parallel) = primary.parallel.get() {
                let mut set = parallel.lock().unwrap();
                let clients = set.ordered(&primary.client);
                if !clients.is_empty() && primary.client.active_tcp_streams() != 0 {
                    set.keep_until = Some(Instant::now() + SPARE_IDLE);
                }
                let can_grow = clients.len() < MAX_SESSIONS;
                (clients, can_grow, set.retry_at)
            } else {
                (Vec::new(), true, None)
            };
            if extra.is_empty() {
                // Check a solitary path before arming the expansion timer.
                // A silent peer is not evidence that stream credit ran out.
                hopium_hysteria2::diagnostics::stage(
                    "client.activity",
                    primary.client.check_after_idle(),
                )
                .await?;
                tokio::select! {
                    biased;
                    _ = self.stop.cancelled() => return Err(invalid("Hysteria2 pool stopped")),
                    result = Client::reserve_tcp_on_any(std::slice::from_ref(&primary.client)) => return result,
                    _ = self.expand(primary, egress, 1, retry_at, &mut growth) => continue,
                }
            }

            // Each connection can fail independently. Verify quiet paths
            // concurrently so a silent primary cannot block a live spare.
            // Poll verified lanes first. An outstanding credit wait on one
            // of them can justify expansion even if a different peer is
            // silent. Activity checks alone never start a handshake.
            use futures_util::{StreamExt, stream::FuturesUnordered};
            let started = Instant::now();
            let mut checking = extra
                .iter()
                .map(|client| async move { (client, client.check_after_idle().await) })
                .collect::<FuturesUnordered<_>>();
            let mut slots = FuturesUnordered::new();
            loop {
                let checking_paths = !checking.is_empty();
                let result = tokio::select! {
                    biased;
                    _ = self.stop.cancelled() => return Err(invalid("Hysteria2 pool stopped")),
                    Some(result) = slots.next(), if !slots.is_empty() => result,
                    Some((client, check)) = checking.next(), if !checking.is_empty() => {
                        match check {
                            Ok(()) => {
                                slots.push(Client::reserve_tcp_on_any(std::slice::from_ref(client)));
                                continue;
                            }
                            Err(e) => Err(e),
                        }
                    }
                    _ = async {
                        // Only reached after a verified path blocked. A slower
                        // sibling may still have credit. Give the outstanding
                        // probes time to return without waiting for idle timeout.
                        let earliest = if checking_paths {
                            let grace = extra.iter().map(Client::activity_grace)
                                .max().unwrap_or_default().min(BLOCKED_EXPANSION_TIMEOUT);
                            retry_at.max(Some(started + grace))
                        } else {
                            retry_at
                        };
                        self.expand(primary, egress, extra.len(), earliest, &mut growth).await
                    }, if can_grow && !slots.is_empty() => continue 'choose,
                };
                if result.is_err()
                    && !primary.client.is_closed()
                    && extra.iter().any(Client::is_closed)
                {
                    // Remove closed siblings, including one lost while
                    // waiting for MAX_STREAMS in an otherwise full pool.
                    continue 'choose;
                }
                return result;
            }
        }
    }

    async fn expand(
        &self,
        primary: &Entry,
        egress: Egress,
        previous: usize,
        retry_at: Option<Instant>,
        growth: &mut Option<Arc<Growth>>,
    ) {
        // The existing open futures remain armed and win immediately on
        // MAX_STREAMS. Do not start a new QUIC handshake for a short gap.
        // A caller already blocked when an expansion failed must get another
        // chance after backoff, even if nobody else calls open_tcp. The credit
        // and cancellation branches stay armed during this wait.
        let parallel = primary.parallel.get_or_init(Arc::default);
        let slot = growth.get_or_insert_with(|| {
            let mut set = parallel.lock().unwrap();
            if let Some(slot) = set.opening.upgrade() {
                return slot;
            }
            let slot = Arc::new(Growth::new());
            set.opening = Arc::downgrade(&slot);
            slot
        });
        if slot.get().is_none() {
            let earliest = Instant::now() + CREDIT_GRACE;
            tokio::time::sleep_until(retry_at.map_or(earliest, |at| at.max(earliest))).await;
        }
        let dial = {
            let set = parallel.lock().unwrap();
            if !set.opening.ptr_eq(&Arc::downgrade(slot))
                || set.clients.len() + 1 != previous
                || set.retry_at.is_some_and(|at| at > Instant::now())
            {
                return;
            }
            slot.get_or_init(|| {
                self.dial(
                    egress,
                    vec![primary.route],
                    Instant::now() + BLOCKED_EXPANSION_TIMEOUT,
                )
            })
            .clone()
        };
        let result = timeout(BLOCKED_EXPANSION_TIMEOUT, dial).await;
        let mut set = parallel.lock().unwrap();
        if !set.opening.ptr_eq(&Arc::downgrade(slot)) {
            return;
        }
        set.opening = Weak::new();
        if let Ok(Ok(new)) = result
            && matches!(new.client.congestion_control(), CongestionControl::Bbr(_))
            && !new.client.is_closed()
        {
            set.clients.push(new.client.clone());
            set.trim_when_idle(parallel);
            set.retry_at = None;
        } else {
            set.retry_at = Some(Instant::now() + EXPANSION_BACKOFF);
        }
    }

    fn start(
        &self,
        key: Vec<Candidate>,
        egress: Egress,
        routes: Vec<Candidate>,
        until: Instant,
    ) -> Arc<Flight> {
        let dial = self.dial(egress, routes, until);
        Arc::new(Flight { key, dial })
    }

    fn dial(&self, egress: Egress, routes: Vec<Candidate>, until: Instant) -> Dial {
        let config = self.config.clone();
        let stop = self.stop.clone();
        async move {
            let connect = config.connect_candidates_until(routes, until, |peer, path| {
                egress.udp_on_path(peer, *path)
            });
            let (client, peer, path) = tokio::select! {
                _=stop.cancelled()=>return Err(Arc::new(invalid("Hysteria2 pool stopped"))),
                result=connect=>result.map_err(Arc::new)?,
            };
            Ok(Arc::new(Entry {
                route: (peer, path),
                client,
                parallel: OnceLock::new(),
            }))
        }
        .boxed()
        .shared()
    }
}

#[cfg(all(test, feature = "hysteria2-inbound"))]
mod tests {
    use super::*;
    use hopium_hysteria2::{Request, Server, ServerConfig};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    async fn pool_fixture() -> (Server, Entry, Pool) {
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()]).unwrap();
        let pem = cert.cert.pem();
        let password = getrandom::u64().unwrap().to_string();
        let server = Server::bind(
            "127.0.0.1:0".parse().unwrap(),
            ServerConfig::new(
                &pem,
                &cert.signing_key.serialize_pem(),
                vec![password.clone()],
            )
            .unwrap(),
        )
        .unwrap();
        let addr = server.local_addr().unwrap();
        let config = ClientConfig::new(
            "127.0.0.1".into(),
            addr.port(),
            "localhost".into(),
            password,
            Some(pem),
        )
        .unwrap();
        let primary = Entry {
            route: (addr, NetworkPath::default()),
            client: config.connect().await.unwrap(),
            parallel: OnceLock::new(),
        };
        let pool = Pool::new(config);
        (server, primary, pool)
    }

    async fn handshake_handoff(sessions: usize, release_stream: bool, cancel_all: bool) {
        use tokio::net::UdpSocket;
        let (server, mut primary, pool) = pool_fixture().await;
        let mut held = Vec::new();
        let egress = Egress::default();
        for _ in 0..sessions * 64 {
            let slot = pool.reserve(&primary, egress).await.unwrap();
            let mut client = slot.open("127.0.0.1:8080", true).await.unwrap();
            let Request::Tcp(q) = server.accept().await.unwrap() else {
                panic!()
            };
            let mut peer = q.accept().await.unwrap();
            peer.write_u8(42).await.unwrap();
            assert_eq!(client.read_u8().await.unwrap(), 42);
            held.push((client, peer));
        }
        // Delay only the new handshake. Installed connections keep the
        // original server socket. No change to their path or credit.
        let via = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let upstream = primary.route.0;
        primary.route.0 = via.local_addr().unwrap();
        let open = || pool.reserve(&primary, egress);
        let mut first = Box::pin(open());
        let mut next = Box::pin(open());
        if release_stream {
            // Both are already out of credit. Only one timer will be
            // driven to expiry before a slot returns on an existing path.
            primary.client.check_after_idle().await.unwrap();
            assert!(futures_util::poll!(&mut first).is_pending());
            assert!(futures_util::poll!(&mut next).is_pending());
        }
        let mut packet = vec![0u8; 65536];
        let (len, source) = tokio::select! {
            _=&mut first=>panic!("a full path opened without a reply"),
            packet=via.recv_from(&mut packet)=>packet.unwrap(),
        };
        let state = primary.parallel.get().unwrap();
        let opening = state.lock().unwrap().opening.clone();
        assert!(opening.upgrade().is_some());
        if !release_stream {
            // In this order the second request joins AFTER the first
            // handshake packet has actually left the original socket.
            primary.client.check_after_idle().await.unwrap();
            assert!(futures_util::poll!(&mut next).is_pending());
        }
        if release_stream {
            let (mut client, mut peer) = held.pop().unwrap();
            client.shutdown().await.unwrap();
            assert_eq!(peer.read(&mut [0]).await.unwrap(), 0);
            peer.shutdown().await.unwrap();
            assert_eq!(client.read(&mut [0]).await.unwrap(), 0);
            drop((client, peer));
            let grant = first.await.unwrap();
            let mut client = grant.open("127.0.0.1:8081", true).await.unwrap();
            let Request::Tcp(q) = server.accept().await.unwrap() else {
                panic!()
            };
            assert_eq!(q.destination(), "127.0.0.1:8081");
            let mut peer = q.accept().await.unwrap();
            peer.write_u8(43).await.unwrap();
            assert_eq!(client.read_u8().await.unwrap(), 43);
            held.push((client, peer));
        } else {
            drop(first);
        }
        if cancel_all {
            drop(next);
            assert!(opening.upgrade().is_none());
            assert_eq!(state.lock().unwrap().clients.len() + 1, sessions);
            return;
        }
        assert!(
            opening.upgrade().is_some(),
            "blocked caller lost the in-flight handshake"
        );
        // Now let only the original handshake complete. Starting a new
        // socket here would fail the peer check or the enclosing timeout.
        via.send_to(&packet[..len], upstream).await.unwrap();
        let relay = tokio::spawn(async move {
            loop {
                let (n, sender) = via.recv_from(&mut packet).await.unwrap();
                let target = if sender == upstream {
                    source
                } else {
                    assert_eq!(sender, source);
                    upstream
                };
                via.send_to(&packet[..n], target).await.unwrap();
            }
        });
        let mut client = next
            .await
            .unwrap()
            .open("127.0.0.1:8082", true)
            .await
            .unwrap();
        let Request::Tcp(q) = server.accept().await.unwrap() else {
            panic!()
        };
        assert_eq!(q.destination(), "127.0.0.1:8082");
        let mut peer = q.accept().await.unwrap();
        peer.write_u8(44).await.unwrap();
        assert_eq!(client.read_u8().await.unwrap(), 44);
        assert!(
            timeout(Duration::from_millis(40), server.accept())
                .await
                .is_err()
        );
        assert_eq!(state.lock().unwrap().clients.len() + 1, sessions + 1);
        assert!(opening.upgrade().is_none());
        relay.abort();
        let _ = relay.await;
    }

    #[tokio::test]
    async fn cancelled_growth_caller_leaves_the_dial_with_the_next_credit_waiter() {
        timeout(Duration::from_secs(8), handshake_handoff(1, false, false))
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn one_returned_stream_does_not_restart_the_sibling_handshake() {
        timeout(Duration::from_secs(12), handshake_handoff(3, true, false))
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn cancelling_the_last_growth_caller_abandons_the_handshake() {
        timeout(Duration::from_secs(8), handshake_handoff(1, false, true))
            .await
            .unwrap();
    }

    // Exercise the reservation layer below the engine's 256 inbound slots.
    // Peer credit can be smaller than, or equal to, the listener capacity.
    #[tokio::test]
    async fn saturated_pool_cancels_waiters_and_reuses_one_returned_slot() {
        timeout(Duration::from_secs(20), async {
            let (server, primary, pool) = pool_fixture().await;
            let egress = Egress::default();
            let open = || pool.reserve(&primary, egress);
            let mut active = Vec::new();
            for _ in 0..(MAX_SESSIONS * 64) {
                let mut stream = open()
                    .await
                    .unwrap()
                    .open("127.0.0.1:8080", true)
                    .await
                    .unwrap();
                let Request::Tcp(q) = server.accept().await.unwrap() else {
                    panic!()
                };
                let mut peer = q.accept().await.unwrap();
                peer.write_u8(42).await.unwrap();
                assert_eq!(stream.read_u8().await.unwrap(), 42);
                active.push((stream, peer));
            }
            let state = primary.parallel.get().unwrap();
            let leases = || {
                let set = state.lock().unwrap();
                assert_eq!(set.clients.len() + 1, MAX_SESSIONS);
                assert!(set.opening.upgrade().is_none());
                set.clients
                    .iter()
                    .map(Client::active_tcp_streams)
                    .sum::<usize>()
                    + primary.client.active_tcp_streams()
            };
            assert_eq!(leases(), active.len());
            assert!(timeout(Duration::from_millis(50), open()).await.is_err());
            assert_eq!(leases(), active.len());
            let mut waiting = Box::pin(open());
            assert!(futures_util::poll!(&mut waiting).is_pending());
            let (mut stream, mut peer) = active.pop().unwrap();
            stream.shutdown().await.unwrap();
            assert_eq!(peer.read(&mut [0]).await.unwrap(), 0);
            // FIN on one half must not grant a new bidirectional stream.
            assert!(
                timeout(Duration::from_millis(30), &mut waiting)
                    .await
                    .is_err()
            );
            peer.shutdown().await.unwrap();
            assert_eq!(stream.read(&mut [0]).await.unwrap(), 0);
            drop((stream, peer));
            let grant = timeout(Duration::from_secs(2), waiting)
                .await
                .unwrap()
                .unwrap();
            assert_eq!(leases(), active.len() + 1);
            drop(grant);
            drop(active);
            assert_eq!(leases(), 0);
            pool.clear();
            assert!(open().await.is_err());
        })
        .await
        .unwrap()
    }
}
