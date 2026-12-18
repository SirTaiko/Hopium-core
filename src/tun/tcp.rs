//! Passive TCP endpoints for the application side of a TUN device.
//!
//! The device task is the sole owner of the flow table and protocol state.
//! Relays exchange bytes through bounded queues and wake only the affected
//! endpoint. No host TCP listener, NAT tuple, or task per timer is involved.
mod receive;
mod send;
mod stream;
mod upload;
mod wire;

use super::ip::Ip;
use crate::config::Optimisation;
use receive::Receive;
use send::{Send, before};
use std::{
    collections::{BTreeSet, HashMap, VecDeque},
    hash::{BuildHasher, RandomState},
    io,
    net::SocketAddr,
    sync::{Arc, Mutex, atomic::AtomicUsize},
    time::{Duration, Instant},
};
pub(super) use stream::Stream;
use stream::{Budget, Buffers, Shared, Wake};
use tokio::sync::mpsc;
pub(super) use wire::Output;
#[cfg(any(windows, target_os = "linux"))]
pub(super) use wire::SegmentWriter;
#[cfg(target_os = "linux")]
pub(super) use wire::seed;
use wire::{ACK, FIN, Key, RST, SYN, Segment};

const IDLE: Duration = Duration::from_secs(7200);
const ORPHAN: Duration = Duration::from_secs(60);
const TIME_WAIT: Duration = Duration::from_secs(120);

#[derive(Clone, Copy)]
pub(super) struct Link {
    pub mtu: usize,
    /// Number of MSS-sized payloads in one offloaded write. Always 1
    /// on a TUN without a negotiated segmentation facility.
    pub segments: usize,
}

#[derive(Clone, Copy)]
struct Settings {
    rx_limit: usize,
    tx_limit: usize,
    scale: u8,
    flows: usize,
}

#[derive(Clone, Copy)]
struct Handshake {
    iss: u32,
    next: u32,
    peer_scale: Option<u8>,
    mss: usize,
    retries: u8,
    expiry: Instant,
}
impl Handshake {
    fn new(s: &Segment<'_>, iss: u32, now: Instant) -> Self {
        let default_mss = if s.key.app.is_ipv4() { 536 } else { 1220 };
        Self {
            iss,
            next: s.seq.wrapping_add(1),
            peer_scale: s.scale,
            mss: s.mss.map(usize::from).unwrap_or(default_mss),
            retries: 0,
            expiry: now + Duration::from_secs(1),
        }
    }
    fn reply(self, k: Key, link: Link, settings: Settings, out: &mut Output) {
        out.begin(k, self.iss, self.next, SYN | ACK, 65535);
        out.syn_options(k, link.mtu, self.peer_scale.map(|_| settings.scale));
        out.finish(k, None);
    }
}

struct Connection {
    id: u64,
    buffers: Shared,
    recv: Receive,
    send: Send,
    last: Instant,
    path: Option<usize>,
    ack: bool,
    queued: bool,
    orphan: bool,
    passive_close: bool,
}

impl Connection {
    fn accept(
        h: Handshake,
        s: &Segment<'_>,
        id: u64,
        settings: Settings,
        budget: Budget,
        now: Instant,
    ) -> Self {
        Self {
            id,
            buffers: Arc::new(Mutex::new(Buffers::new(
                settings.rx_limit,
                settings.tx_limit,
                budget,
            ))),
            recv: Receive::new(h.next, h.peer_scale.map_or(0, |_| settings.scale)),
            send: Send::new(h.iss.wrapping_add(1), s, h.peer_scale.unwrap_or(0), h.mss),
            last: now,
            path: None,
            ack: false,
            queued: false,
            orphan: false,
            passive_close: false,
        }
    }
    fn expiry(&self) -> Instant {
        let idle = self.last + if self.orphan { ORPHAN } else { IDLE };
        self.send.timer.map_or(idle, |t| t.min(idle))
    }

    fn queue(&mut self, key: Key, ready: &mut VecDeque<Wake>) {
        if !self.queued {
            self.queued = true;
            ready.push_back((key, self.id));
        }
    }

    fn receive(
        &mut self,
        s: &Segment<'_>,
        now: Instant,
        ready: &mut VecDeque<Wake>,
        out: &mut Output,
    ) -> Transition {
        let k = s.key;
        if !self.recv.acceptable(s) {
            if !s.has(RST) {
                self.ack = true;
                self.queue(k, ready);
            }
            return Transition::Keep;
        }
        // Only a reset at RCV.NXT is authoritative. Challenge other in-window
        // resets and unexpected SYNs with the current cumulative ACK.
        if s.has(RST) && s.seq == self.recv.next {
            return Transition::Remove;
        }
        if s.has(RST | SYN) {
            self.ack = true;
            self.queue(k, ready);
            return Transition::Keep;
        }
        if !s.has(ACK) {
            return Transition::Keep;
        }
        let mut b = self.buffers.lock().unwrap();
        if b.error.is_some() || b.dropped && (!b.shutdown || !s.data.is_empty()) {
            out.empty(k, self.send.next, 0, RST);
            return Transition::Remove;
        }
        if !self.send.ack(&mut b, s, now) {
            self.ack = true;
        } else {
            self.last = now;
            if s.len() != 0 {
                if let Err(e) = self.recv.accept(&mut b, s) {
                    b.fail(e.kind());
                    out.empty(k, self.send.next, 0, RST);
                    return Transition::Remove;
                }
                // Only an in-order FIN reaches EOF. Remember who closed
                // first even if the relay still has a response to write.
                if b.eof && !b.shutdown {
                    self.passive_close = true;
                }
                self.ack = true;
            }
        }
        if b.eof && self.send.finished {
            if self.ack {
                out.empty(k, self.send.next, self.recv.next, ACK);
            }
            // RFC 9293 §3.10.7.4: a valid ACK of our FIN in LAST-ACK
            // closes the connection. TIME-WAIT belongs to the active
            // closer (both endpoints in a simultaneous close).
            return if self.passive_close {
                Transition::Remove
            } else {
                Transition::Wait
            };
        }
        self.send.arm(&b, now);
        let pending = self.ack || self.send.ready(&b) || self.recv.update_due(&b);
        drop(b);
        if pending {
            self.queue(k, ready);
        }
        Transition::Keep
    }

    fn output(
        &mut self,
        k: Key,
        link: Link,
        now: Instant,
        out: &mut Output,
        notice: bool,
        ready: &mut VecDeque<Wake>,
    ) -> Transition {
        let mut b = self.buffers.lock().unwrap();
        if notice {
            b.notified = false;
        } else {
            self.queued = false;
        }
        if b.error.is_some() || b.dropped && (!b.shutdown || b.readable != 0) {
            out.empty(k, self.send.next, 0, RST);
            return Transition::Remove;
        }
        self.orphan = b.dropped;
        let mtu = self.path.map_or(link.mtu, |v| v.min(link.mtu));
        let mss = k.mss(mtu).min(self.send.mss);
        let batch = (mss * link.segments).min(k.mss(65535));
        let plan = self.send.plan(&b, mss, batch, now);
        if plan.is_some() || self.ack || self.recv.update_due(&b) {
            let win = self.recv.advertise(&mut b);
            self.ack = false;
            if let Some(p) = plan {
                out.begin(k, p.seq, self.recv.next, p.flags, win);
                let (a, z) = b.tx.slices(p.offset, p.n);
                out.data(k, a, z, (p.n > mss).then_some(mss as u16));
                // Retransmissions and unanswered persist probes cannot
                // keep a silent peer alive. An actual ACK refreshes last.
                if p.progress {
                    self.last = now;
                }
            } else {
                out.begin(k, self.send.next, self.recv.next, ACK, win);
                out.finish(k, None);
            }
        }
        self.send.arm(&b, now);
        let more = self.send.ready(&b);
        drop(b);
        if more {
            self.queue(k, ready);
        }
        Transition::Keep
    }
}

impl Drop for Connection {
    fn drop(&mut self) {
        let mut b = self.buffers.lock().unwrap();
        if b.error.is_none() && !(b.eof && self.send.finished) {
            b.fail(io::ErrorKind::ConnectionReset);
        }
    }
}

enum Transition {
    Keep,
    Remove,
    Wait,
}
enum State {
    Syn(Handshake),
    Open(Box<Connection>),
    // Keep only enough state to acknowledge a repeated final FIN.
    Wait { seq: u32, ack: u32, expiry: Instant },
}
impl State {
    fn expiry(&self) -> Instant {
        match self {
            Self::Syn(h) => h.expiry,
            Self::Open(c) => c.expiry(),
            Self::Wait { expiry, .. } => *expiry,
        }
    }
}

struct Entry {
    state: State,
    timer: Instant,
}
impl Entry {
    fn rearm(&mut self, k: Key, now: Instant, timers: &mut BTreeSet<(Instant, Key)>) {
        // Never accumulate a timer per ACK. An earlier alarm may simply
        // re-arm itself when it fires if the true deadline moved later.
        let deadline = self.state.expiry();
        if self.timer <= now || deadline < self.timer {
            timers.remove(&(self.timer, k));
            timers.insert((deadline, k));
            self.timer = deadline;
        }
    }
}
pub(super) struct Stack {
    entries: HashMap<Key, Entry>,
    timers: BTreeSet<(Instant, Key)>,
    ready: VecDeque<Wake>,
    writer: mpsc::UnboundedSender<Wake>,
    notices: mpsc::UnboundedReceiver<Wake>,
    next_id: u64,
    epoch: Instant,
    isn: RandomState,
    settings: Settings,
    budget: Budget,
    active: usize,
    prefer_notices: bool,
}

pub(super) struct Event {
    key: Key,
    kind: Kind,
}
enum Kind {
    Timer,
    Ready(u64),
    Notice(u64),
}

impl Stack {
    pub fn new(mode: Optimisation) -> Self {
        let (settings, memory) = match mode {
            Optimisation::Client => (
                Settings {
                    rx_limit: 512 * 1024,
                    // Wintun shares a transmit ring across all connections.
                    // Bound the bytes waiting for local ACKs without reducing
                    // the advertised upload window or the proxy's WAN window.
                    tx_limit: if cfg!(windows) {
                        128 * 1024
                    } else {
                        512 * 1024
                    },
                    scale: 4,
                    flows: 4096,
                },
                64 * 1024 * 1024,
            ),
            Optimisation::Server => (
                Settings {
                    rx_limit: 2 * 1024 * 1024,
                    tx_limit: 2 * 1024 * 1024,
                    scale: 6,
                    flows: 16384,
                },
                256 * 1024 * 1024,
            ),
        };
        let (writer, notices) = mpsc::unbounded_channel();
        Self {
            entries: HashMap::new(),
            timers: BTreeSet::new(),
            ready: VecDeque::new(),
            writer,
            notices,
            next_id: 0,
            epoch: Instant::now(),
            isn: RandomState::new(),
            settings,
            budget: Arc::new(AtomicUsize::new(memory)),
            active: 0,
            prefer_notices: true,
        }
    }

    fn commit(&mut self, k: Key, change: Transition, now: Instant) {
        let entry = self.entries.get_mut(&k).unwrap();
        match change {
            Transition::Keep => {}
            Transition::Remove => {
                if !matches!(entry.state, State::Wait { .. }) {
                    self.active -= 1;
                }
                self.timers.remove(&(entry.timer, k));
                self.entries.remove(&k);
                return;
            }
            Transition::Wait => {
                let State::Open(c) = &entry.state else {
                    unreachable!()
                };
                self.active -= 1;
                entry.state = State::Wait {
                    seq: c.send.next,
                    ack: c.recv.next,
                    expiry: now + TIME_WAIT,
                };
            }
        }
        entry.rearm(k, now, &mut self.timers);
    }

    pub fn input(
        &mut self,
        ip: Ip,
        packet: &[u8],
        partial: bool,
        link: Link,
        now: Instant,
        out: &mut Output,
    ) -> Option<(Stream, SocketAddr, SocketAddr)> {
        out.clear();
        let s = Segment::parse(ip, packet, partial)?;
        let k = s.key;
        if s.initial() {
            if let Some(entry) = self.entries.get(&k) {
                match &entry.state {
                    State::Syn(h) if s.seq.wrapping_add(1) == h.next => {
                        h.reply(k, link, self.settings, out);
                        return None;
                    }
                    State::Wait { ack, .. } if before(*ack, s.seq) => {
                        self.commit(k, Transition::Remove, now)
                    }
                    _ => {}
                }
            }
            if !self.entries.contains_key(&k) {
                if self.active >= self.settings.flows
                    || self.entries.len() >= self.settings.flows * 8
                {
                    out.reset(&s);
                    return None;
                }
                let tick = (now.duration_since(self.epoch).as_micros() / 4) as u32;
                let iss = (self.isn.hash_one(k) as u32).wrapping_add(tick);
                let h = Handshake::new(&s, iss, now);
                self.entries.insert(
                    k,
                    Entry {
                        state: State::Syn(h),
                        timer: h.expiry,
                    },
                );
                self.timers.insert((h.expiry, k));
                self.active += 1;
                h.reply(k, link, self.settings, out);
                return None;
            }
        }
        let Some(entry) = self.entries.get_mut(&k) else {
            out.reset(&s);
            return None;
        };
        let mut accept = None;
        if let State::Syn(h) = entry.state {
            if s.has(RST) {
                if s.seq == h.next {
                    self.commit(k, Transition::Remove, now);
                }
                return None;
            }
            if s.has(SYN) || !s.has(ACK) {
                return None;
            }
            if s.ack != h.iss.wrapping_add(1) {
                out.reset(&s);
                return None;
            }
            if s.seq.wrapping_sub(h.next) >= 65535 {
                h.reply(k, link, self.settings, out);
                return None;
            }
            self.next_id = self.next_id.wrapping_add(1);
            let c =
                Connection::accept(h, &s, self.next_id, self.settings, self.budget.clone(), now);
            accept = Some((
                Stream {
                    buffers: c.buffers.clone(),
                    wake: self.writer.clone(),
                    id: (k, c.id),
                },
                k.app,
                k.target,
            ));
            entry.state = State::Open(Box::new(c));
        }
        let change = match &mut entry.state {
            State::Open(c) => c.receive(&s, now, &mut self.ready, out),
            State::Wait { seq, ack, expiry } => {
                if !s.has(RST) && s.len() != 0 {
                    out.empty(k, *seq, *ack, ACK);
                    if s.has(FIN) && s.seq.wrapping_add(s.len()) == *ack {
                        *expiry = now + TIME_WAIT;
                    }
                }
                Transition::Keep
            }
            State::Syn(_) => unreachable!(),
        };
        if matches!(change, Transition::Remove) {
            accept = None;
        }
        if matches!(change, Transition::Keep) {
            entry.rearm(k, now, &mut self.timers);
        } else {
            self.commit(k, change, now);
        }
        accept
    }

    pub fn path_mtu(&mut self, ip: Ip, quote: &[u8], mtu: usize) {
        let Some((target, app)) = ip.ports(quote) else {
            return;
        };
        let key = Key { app, target };
        let Some(Entry {
            state: State::Open(c),
            ..
        }) = self.entries.get_mut(&key)
        else {
            return;
        };
        // A PTB must quote an outstanding byte on the same connection in the
        // transmit direction. The caller has validated the ICMP envelope.
        let seq = wire::u32be(&quote[ip.header + 4..]);
        if c.send.contains(seq) && c.path.is_none_or(|old| mtu < old) {
            c.path = Some(mtu);
            c.send.restart_flight();
            c.queue(key, &mut self.ready);
        }
    }

    fn notice(&mut self) -> Option<Event> {
        self.notices.try_recv().ok().map(|(key, id)| Event {
            key,
            kind: Kind::Notice(id),
        })
    }

    pub fn immediate(&mut self, now: Instant) -> Option<Event> {
        if let Some(&(when, key)) = self.timers.first()
            && when <= now
        {
            return Some(Event {
                key,
                kind: Kind::Timer,
            });
        }
        self.prefer_notices = !self.prefer_notices;
        if self.prefer_notices
            && let Some(n) = self.notice()
        {
            return Some(n);
        }
        if let Some((key, id)) = self.ready.pop_front() {
            return Some(Event {
                key,
                kind: Kind::Ready(id),
            });
        }
        self.notice()
    }

    pub async fn next(&mut self) -> Event {
        if let Some(e) = self.immediate(Instant::now()) {
            return e;
        }
        let (key, id) = if let Some(&(t, key)) = self.timers.first() {
            tokio::select! {
                wake=self.notices.recv()=>wake,
                _=tokio::time::sleep_until(t.into())=>return Event{key,kind:Kind::Timer},
            }
        } else {
            self.notices.recv().await
        }
        .expect("stack owns sender");
        Event {
            key,
            kind: Kind::Notice(id),
        }
    }

    pub fn drive(&mut self, e: Event, link: Link, now: Instant, out: &mut Output) {
        out.clear();
        let k = e.key;
        let Some(entry) = self.entries.get_mut(&k) else {
            return;
        };
        let change = match e.kind {
            Kind::Notice(id) | Kind::Ready(id) => {
                let State::Open(c) = &mut entry.state else {
                    return;
                };
                if c.id != id {
                    return;
                }
                c.output(
                    k,
                    link,
                    now,
                    out,
                    matches!(e.kind, Kind::Notice(_)),
                    &mut self.ready,
                )
            }
            Kind::Timer if entry.state.expiry() > now => Transition::Keep,
            Kind::Timer => match &mut entry.state {
                State::Wait { .. } => Transition::Remove,
                State::Syn(h) if h.retries >= 4 => Transition::Remove,
                State::Syn(h) => {
                    h.retries += 1;
                    h.expiry = now + Duration::from_secs(1 << h.retries);
                    h.reply(k, link, self.settings, out);
                    Transition::Keep
                }
                State::Open(c) => {
                    let idle = if c.orphan { ORPHAN } else { IDLE };
                    if now.duration_since(c.last) >= idle || !c.send.expire(now) {
                        c.buffers.lock().unwrap().fail(io::ErrorKind::TimedOut);
                        out.empty(k, c.send.next, 0, RST);
                        Transition::Remove
                    } else {
                        c.queue(k, &mut self.ready);
                        Transition::Keep
                    }
                }
            },
        };
        if matches!(change, Transition::Keep) {
            entry.rearm(k, now, &mut self.timers);
        } else {
            self.commit(k, change, now);
        }
    }
}

#[cfg(test)]
mod tests;
