use super::packet::Tuple;
use std::{
    collections::HashMap,
    net::SocketAddr,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

const SYN_TIMEOUT: Duration = Duration::from_secs(30);
const TIME_WAIT: Duration = Duration::from_secs(120);

struct Entry {
    tuple: Tuple,
    initial_sequence: u32,
    state: State,
}

#[derive(Clone, Copy)]
enum State {
    Pending(Instant),
    Open,
    Closed(Instant),
}

pub(super) struct Table {
    max_flows: usize,
    by_tuple: HashMap<Tuple, u16>,
    by_port: HashMap<u16, Entry>,
    next: u16,
    swept: Instant,
}

impl Table {
    pub fn new(max_flows: usize) -> Self {
        Self {
            max_flows,
            by_tuple: HashMap::new(),
            by_port: HashMap::new(),
            next: 1024,
            swept: Instant::now(),
        }
    }
    pub fn sweep(&mut self, now: Instant) {
        if now.duration_since(self.swept) < Duration::from_secs(1) {
            return;
        }
        self.swept = now;
        self.by_port.retain(|port, entry| {
            let keep = match entry.state {
                State::Pending(start) => now.duration_since(start) < SYN_TIMEOUT,
                State::Closed(end) => now.duration_since(end) < TIME_WAIT,
                State::Open => true,
            };
            if !keep && self.by_tuple.get(&entry.tuple) == Some(port) {
                self.by_tuple.remove(&entry.tuple);
            }
            keep
        });
    }
    pub fn forward(
        &mut self,
        tuple: Tuple,
        initial: bool,
        sequence: u32,
        now: Instant,
    ) -> Option<u16> {
        self.sweep(now);
        if let Some(&port) = self.by_tuple.get(&tuple) {
            let entry = self.by_port.get(&port)?;
            if !initial || entry.initial_sequence == sequence {
                return Some(port);
            }
            if matches!(entry.state, State::Open) {
                return None;
            }
            // A new SYN after close has a fresh synthetic 4-tuple. Leave the old
            // port quarantined so delayed kernel packets cannot enter its replacement.
        }
        if !initial || self.by_port.len() >= self.max_flows {
            return None;
        }
        loop {
            let port = self.next;
            self.next = self.next.checked_add(1).unwrap_or(1024);
            if let std::collections::hash_map::Entry::Vacant(slot) = self.by_port.entry(port) {
                slot.insert(Entry {
                    tuple,
                    initial_sequence: sequence,
                    state: State::Pending(now),
                });
                self.by_tuple.insert(tuple, port);
                return Some(port);
            }
        }
    }

    pub fn reverse(&self, port: u16) -> Option<Tuple> {
        let entry = self.by_port.get(&port)?;
        if self.by_tuple.get(&entry.tuple) != Some(&port) {
            return None;
        }
        Some(Tuple {
            source: entry.tuple.destination,
            destination: entry.tuple.source,
        })
    }

    pub fn active_port(&self, tuple: Tuple) -> Option<u16> {
        let port = *self.by_tuple.get(&tuple)?;
        (!matches!(self.by_port.get(&port)?.state, State::Closed(_))).then_some(port)
    }

    pub fn accept(table: &Arc<Mutex<Self>>, port: u16) -> Option<Lease> {
        let mut state = table.lock().unwrap();
        state.sweep(Instant::now());
        let tuple = state.by_port.get(&port)?.tuple;
        if state.by_tuple.get(&tuple) != Some(&port) {
            return None;
        }
        let entry = state.by_port.get_mut(&port)?;
        if !matches!(entry.state, State::Pending(_)) {
            return None;
        }
        entry.state = State::Open;
        Some(Lease {
            tuple,
            port,
            table: table.clone(),
        })
    }
}

pub(crate) struct Lease {
    tuple: Tuple,
    port: u16,
    table: Arc<Mutex<Table>>,
}
impl Lease {
    pub fn addresses(&self) -> (SocketAddr, SocketAddr) {
        (self.tuple.source, self.tuple.destination)
    }
}
impl Drop for Lease {
    fn drop(&mut self) {
        if let Some(entry) = self.table.lock().unwrap().by_port.get_mut(&self.port) {
            entry.state = State::Closed(Instant::now());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn reuse_quarantine_and_timeouts() {
        let start = Instant::now();
        let tuple = Tuple {
            source: "192.0.2.1:50000".parse().unwrap(),
            destination: "198.51.100.40:80".parse().unwrap(),
        };
        let state = Arc::new(Mutex::new(Table::new(2)));
        let mut table = state.lock().unwrap();
        assert_eq!(table.forward(tuple, false, 1, start), None);
        let port = table.forward(tuple, true, 1, start).unwrap();
        assert_eq!(table.forward(tuple, true, 1, start), Some(port)); // retransmitted SYN
        drop(table);
        let lease = Table::accept(&state, port).unwrap();
        assert!(Table::accept(&state, port).is_none());
        assert_eq!(state.lock().unwrap().forward(tuple, true, 2, start), None);
        drop(lease);
        let mut table = state.lock().unwrap();
        let replacement = table.forward(tuple, true, 2, start).unwrap();
        assert_ne!(replacement, port);
        assert!(table.forward(tuple, true, 3, start).is_none());
        assert!(table.reverse(port).is_none());
        assert_eq!(
            table.reverse(replacement).unwrap().source,
            tuple.destination
        );
        table.sweep(start + SYN_TIMEOUT + Duration::from_secs(2));
        assert!(table.reverse(replacement).is_none());
        assert!(table.by_port.contains_key(&port));
        table.sweep(start + TIME_WAIT + Duration::from_secs(2));
        assert!(table.by_port.is_empty() && table.by_tuple.is_empty());
    }
}
