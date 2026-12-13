use super::{MAX_SAMPLES, Packet};
use std::collections::VecDeque;

/// Packets sent in a single QUIC batch can share all sampler state except
/// cumulative bytes and flight. A bit per packet keeps ACK/loss order arbitrary.
#[derive(Clone)]
struct Run {
    first: u64,
    packet: Packet,
    pending: u64,
}

impl Run {
    fn sample(&self, offset: u64) -> Packet {
        let mut sample = self.packet;
        let delta = sample.size * offset;
        sample.sent.bytes += delta;
        sample.flight += delta;
        sample
    }

    fn extend(&mut self, number: u64, packet: Packet) -> bool {
        let offset = number - self.first;
        if offset >= 64 || self.sample(offset) != packet {
            return false;
        }
        self.pending |= 1 << offset;
        true
    }
}

#[derive(Clone, Default)]
pub(super) struct History {
    runs: VecDeque<Run>,
    live: usize,
}

impl History {
    pub(super) fn insert(&mut self, number: u64, packet: Packet) {
        if self.live == MAX_SAMPLES {
            let first = &self.runs[0];
            self.remove(first.first + u64::from(first.pending.trailing_zeros()));
        }
        self.live += 1;
        // Data packet numbers increase, but may have arbitrarily large gaps.
        if self
            .runs
            .back_mut()
            .is_some_and(|run| run.extend(number, packet))
        {
            return;
        }
        // One missing ACK cannot keep a growing tail of empty runs alive.
        if self.runs.len() == self.runs.capacity() && self.runs.len() > self.live + self.live / 3 {
            self.runs.retain(|run| run.pending != 0);
        }
        self.runs.push_back(Run {
            first: number,
            packet,
            pending: 1,
        });
    }

    pub(super) fn remove(&mut self, number: u64) -> Option<Packet> {
        let i = if self.runs.get(1).is_none_or(|next| number < next.first) {
            0
        } else {
            self.runs.partition_point(|run| run.first <= number) - 1
        };
        let run = self.runs.get_mut(i)?;
        let offset = number.checked_sub(run.first)?;
        if offset >= 64 || run.pending & (1 << offset) == 0 {
            return None;
        }
        run.pending &= !(1 << offset);
        self.live -= 1;
        let packet = run.sample(offset);
        if i == 0 && run.pending == 0 {
            while self.runs.front().is_some_and(|r| r.pending == 0) {
                self.runs.pop_front();
            }
        }
        // An old path may never report an ACK or loss. Release large buffers
        // after a burst even if that leaves a few samples outstanding. Factor
        // eight hysteresis amortizes compaction over changes in flight size.
        if self.runs.capacity() > 1024 && self.live < self.runs.capacity() / 8 {
            self.runs.retain(|run| run.pending != 0);
            self.runs.shrink_to(512.max(self.live * 2));
        }
        Some(packet)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    fn packet(number: u64) -> Packet {
        let mut p = Packet {
            size: 1400,
            ..Packet::default()
        };
        p.sent.time = number / 44;
        p.sent.bytes = number * p.size;
        p.flight = (number % 44 + 1) * p.size;
        p
    }

    #[test]
    fn exact_samples_after_gaps_reordering_and_eviction() {
        let mut history = History::default();
        let mut reference = BTreeMap::new();
        let mut seed = 43_u64;
        for i in 1..=140_000 {
            let number = i + i / 137 + (i / 8192) * 1_000_000;
            if reference.len() == MAX_SAMPLES {
                reference.pop_first();
            }
            let mut p = packet(number);
            match i % 53 {
                0 => p.size = 82,
                1 => p.previous_ack.bytes = 4000,
                2 => p.previous_send.time = 8,
                3 => p.limited = true,
                4 => p.flight = 1500,
                _ => {}
            }
            history.insert(number, p);
            reference.insert(number, p);
            seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1);
            let back = (seed >> 32) % 512;
            for key in [number.saturating_sub(back), number, number] {
                if key == number && i % 7 != 0 {
                    continue;
                }
                assert_eq!(history.remove(key), reference.remove(&key));
            }
            assert_eq!(history.live, reference.len());
        }
        for (number, p) in reference {
            assert_eq!(history.remove(number), Some(p));
        }
        assert!(history.runs.is_empty());
        assert_eq!(history.live, 0);
    }

    #[test]
    fn batches_compact_and_retire_individual_packets() {
        let mut h = History::default();
        for n in 0..44 {
            h.insert(n, packet(n));
        }
        assert_eq!(h.runs.len(), 1);
        for n in (0..44).rev() {
            assert_eq!(h.remove(n), Some(packet(n)));
            assert_eq!(h.remove(n), None);
        }
        assert!(h.runs.is_empty());
    }

    #[test]
    fn unresolved_first_packet_cannot_pin_retired_runs() {
        let mut h = History::default();
        h.insert(0, packet(0));
        for n in 1..=100_000 {
            h.insert(n, packet(n));
            assert_eq!(h.remove(n), Some(packet(n)));
        }
        assert!(h.runs.len() <= 16);
        assert_eq!(h.remove(0), Some(packet(0)));
        assert!(h.runs.is_empty());
    }

    #[test]
    fn one_missing_ack_after_a_large_transfer() {
        let mut h = History::default();
        // Allocate separate runs with deliberately sparse packet numbers.
        let key = |n: u64| n * 100;
        for i in 0..39_999 {
            h.insert(key(i), packet(i));
        }
        for i in 39_999..120_000 {
            h.insert(key(i), packet(i));
            assert_eq!(h.remove(key(i)), Some(packet(i)));
        }
        let busy = h.runs.capacity();
        for i in 1..39_999 {
            assert_eq!(h.remove(key(i)), Some(packet(i)));
        }
        let idle = h.runs.capacity();
        eprintln!(
            "run_bytes={} busy_slots={busy} idle_slots={idle} live={}",
            std::mem::size_of::<Run>(),
            h.live
        );
        assert!(busy <= 65_536);
        assert!(idle <= 2048);
        assert_eq!(h.remove(0), Some(packet(0)));
        assert!(h.runs.is_empty());
    }

    #[test]
    fn packet_63_retires_without_touching_the_next_run() {
        let mut h = History::default();
        for i in 0..=64 {
            let mut p = packet(i);
            p.sent.time = 1;
            p.flight = p.sent.bytes + p.size;
            h.insert(i, p);
        }
        assert_eq!(h.runs.len(), 2);
        for i in [63, 64, 62, 0] {
            assert_eq!(h.remove(i).unwrap().sent.bytes, i * 1400);
            assert!(h.remove(i).is_none());
        }
        assert_eq!(h.live, 61);
    }
}
