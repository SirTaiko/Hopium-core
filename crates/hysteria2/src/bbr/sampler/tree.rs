// Short Windows paths keep the ordered index. For a long BBR upload,
// choose the compact run representation before any data is in flight.
use super::{MAX_SAMPLES, Packet};
use std::collections::BTreeMap;

#[derive(Clone, Default)]
pub(super) struct History {
    packets: BTreeMap<u64, Packet>,
    #[cfg(windows)]
    grouped: Option<super::grouped::History>,
}

impl History {
    #[cfg(windows)]
    pub(super) fn new(grouped: bool) -> Self {
        Self {
            packets: Default::default(),
            grouped: grouped.then(Default::default),
        }
    }

    pub(super) fn insert(&mut self, number: u64, packet: Packet) {
        #[cfg(windows)]
        if let Some(history) = &mut self.grouped {
            return history.insert(number, packet);
        }
        if self.packets.len() >= MAX_SAMPLES {
            self.packets.pop_first();
        }
        self.packets.insert(number, packet);
    }

    pub(super) fn remove(&mut self, number: u64) -> Option<Packet> {
        #[cfg(windows)]
        if let Some(history) = &mut self.grouped {
            return history.remove(number);
        }
        self.packets.remove(&number)
    }
}

#[cfg(all(test, windows))]
mod tests {
    use super::*;
    #[test]
    fn both_indexes_deliver_the_original_samples_in_arbitrary_order() {
        for grouped in [false, true] {
            let mut store = History::new(grouped);
            assert_eq!(store.grouped.is_some(), grouped);
            for number in 1..=96 {
                let mut packet = Packet {
                    size: 1350,
                    ..Packet::default()
                };
                packet.sent.time = 11;
                packet.sent.bytes = number * 1350;
                packet.flight = number * 1350;
                store.insert(number, packet);
            }
            for number in (1..=96).step_by(2).chain((2..=96).step_by(2)) {
                let p = store.remove(number).unwrap();
                assert_eq!(p.sent.bytes, number * 1350);
                assert_eq!(p.flight, number * 1350);
                assert!(store.remove(number).is_none());
            }
        }
    }
}
