// Keep the ordered packet index on platforms without a demonstrated benefit
// from grouped snapshots. Both stores retire the same oldest pending sample.
use super::{MAX_SAMPLES, Packet};
use std::collections::BTreeMap;

#[derive(Clone, Default)]
pub(super) struct History(BTreeMap<u64, Packet>);

impl History {
    pub(super) fn insert(&mut self, number: u64, packet: Packet) {
        if self.0.len() >= MAX_SAMPLES {
            self.0.pop_first();
        }
        self.0.insert(number, packet);
    }

    pub(super) fn remove(&mut self, number: u64) -> Option<Packet> {
        self.0.remove(&number)
    }
}
