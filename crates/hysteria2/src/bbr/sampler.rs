// SPDX-License-Identifier: MIT
// Adapted from apernet/hysteria under MIT. See NOTICE.md.
#[cfg(windows)]
#[path = "sampler/history.rs"]
mod grouped;
#[cfg_attr(not(target_os = "linux"), path = "sampler/tree.rs")]
mod history;
use history::History;
use std::collections::VecDeque;

// Two maximum windows tolerate reordering and metadata from a retired path.
const MAX_SAMPLES: usize = 40_000;

#[derive(Clone, Copy, Default)]
struct Estimate<T> {
    round: u64,
    score: u64,
    detail: T,
}

/// Three-candidate windowed maximum. Older candidates age out by delivery round.
#[derive(Clone, Default)]
pub(super) struct Window<T>([Estimate<T>; 3]);

impl<T: Copy + Default> Window<T> {
    pub fn best(&self) -> u64 {
        self.0[0].score
    }

    pub fn observe(&mut self, round: u64, score: u64, detail: T) {
        let sample = Estimate {
            round,
            score,
            detail,
        };
        let [best, second, third] = self.0;
        if best.score == 0 || score >= best.score || round.saturating_sub(third.round) > 10 {
            self.0 = [sample; 3];
            return;
        }
        if score >= second.score {
            self.0[1..].fill(sample);
        } else if score >= third.score {
            self.0[2] = sample;
        }
        if round.saturating_sub(best.round) > 10 {
            self.0 = [self.0[1], self.0[2], sample];
            if round.saturating_sub(self.0[0].round) > 10 {
                self.0 = [self.0[1], sample, sample];
            }
        } else if self.0[1].score == best.score && round.saturating_sub(self.0[1].round) > 2 {
            self.0[1..].fill(sample);
        } else if self.0[1].score == self.0[2].score && round.saturating_sub(self.0[2].round) > 5 {
            self.0[2] = sample;
        }
    }
}

#[derive(Clone, Copy, Default, PartialEq, Eq, Debug)]
struct Point {
    time: u64,
    bytes: u64,
}

#[derive(Clone, Copy, Default, PartialEq, Eq, Debug)]
struct Packet {
    sent: Point,
    size: u64,
    previous_send: Point,
    previous_ack: Point,
    flight: u64,
    limited: bool,
}

#[derive(Default)]
pub(super) struct Delivery {
    pub bandwidth: u64,
    pub bw_limited: bool,
    pub min_rtt: Option<u64>,
    pub acked: u64,
    pub lost: u64,
    pub last_limited: Option<bool>,
    pub last_flight: u64,
    pub extra_acked: u64,
}

/// All times are nanoseconds and rates are bits/s. The reference truncates to
/// whole bytes/s before converting an observed delivery slope into bits/s.
pub(super) fn rate(bytes: u64, ns: u64) -> u64 {
    (((bytes as u128 * 1_000_000_000) / u128::from(ns.max(1))) * 8).min(u128::from(u64::MAX)) as u64
}
pub(super) fn bytes_for(bps: u64, ns: u64) -> u64 {
    (u128::from(bps) * u128::from(ns) / 8_000_000_000).min(u128::from(u64::MAX)) as u64
}

#[derive(Clone, Default)]
pub(super) struct Sampler {
    packets: History,
    total_sent: u64,
    pub total_acked: u64,
    previous_send: Point,
    previous_ack: Point,
    recent: [Point; 2],
    candidates: VecDeque<Point>,
    pub limited_until: Option<u64>,
    pub last_sent: u64,
    epoch_start: Option<u64>,
    epoch_bytes: u64,
    // Preserve the epoch byte count and duration to rescale peaks if bandwidth rises.
    pub heights: Window<(u64, u64)>,
}

impl Sampler {
    pub(super) fn reset_aggregation(&mut self) {
        self.epoch_start = None;
        self.epoch_bytes = 0;
        self.heights = Window::default();
        self.candidates.clear();
        self.recent = [self.previous_ack; 2];
    }

    #[cfg(windows)]
    pub(super) fn configure_upload_history(&mut self, long_path: bool) {
        // Never replace a live index, even after idle or packet-number gaps.
        if self.total_sent == 0 {
            self.packets = History::new(long_path);
        }
    }

    pub fn sent(
        &mut self,
        now: u64,
        prior_flight: u64,
        number: u64,
        size: u64,
        conservative: bool,
    ) {
        // Only Data-space sends enter this sampler. Quinn assigns a new
        // packet number even for retransmissions or a change of path.
        debug_assert!(self.total_sent == 0 || number > self.last_sent);
        self.last_sent = number;
        self.total_sent += size;
        let sent = Point {
            time: now,
            bytes: self.total_sent,
        };
        if prior_flight == 0 {
            self.previous_send = sent;
            self.previous_ack = Point {
                time: now,
                bytes: self.total_acked,
            };
            if conservative {
                self.recent = [Point::default(), self.previous_ack];
                self.candidates.clear();
                self.candidates.push_back(self.previous_ack);
            }
        }
        let packet = Packet {
            sent,
            size,
            previous_send: self.previous_send,
            previous_ack: self.previous_ack,
            flight: prior_flight + size,
            limited: self.limited_until.is_some(),
        };
        self.packets.insert(number, packet);
    }

    fn acknowledged(
        &mut self,
        now: u64,
        number: u64,
        packet: Packet,
        conservative: bool,
        delivery: &mut Delivery,
    ) -> bool {
        self.total_acked += packet.size;
        self.previous_send = packet.sent;
        self.previous_ack = Point {
            time: now,
            bytes: self.total_acked,
        };
        if self.limited_until.is_some_and(|last| number > last) {
            self.limited_until = None;
        }
        let mut baseline = packet.previous_ack;
        if conservative {
            if now > self.recent[1].time {
                self.recent[0] = self.recent[1];
            }
            self.recent[1] = self.previous_ack;
            while self
                .candidates
                .get(1)
                .is_some_and(|next| next.bytes <= baseline.bytes)
            {
                self.candidates.pop_front();
            }
            if let Some(point) = self.candidates.front() {
                baseline = *point;
            }
        }
        if packet.previous_send.time == 0 || now <= baseline.time {
            return false;
        }
        let ack_rate = rate(
            self.total_acked.saturating_sub(baseline.bytes),
            now - baseline.time,
        );
        let mut sample = ack_rate;
        if packet.sent.time > packet.previous_send.time {
            sample = sample.min(rate(
                packet.sent.bytes - packet.previous_send.bytes,
                packet.sent.time - packet.previous_send.time,
            ));
        }
        if sample > delivery.bandwidth {
            delivery.bandwidth = sample;
            delivery.bw_limited = packet.limited;
        }
        if now > packet.sent.time {
            let rtt = now - packet.sent.time;
            delivery.min_rtt = Some(delivery.min_rtt.map_or(rtt, |old| old.min(rtt)));
        }
        true
    }

    pub fn delivered(
        &mut self,
        now: u64,
        acks: &[(u64, u16)],
        losses: &[(u64, u16)],
        bps: u64,
        round: u64,
        conservative: bool,
    ) -> Delivery {
        let before = self.total_acked;
        let mut delivery = Delivery::default();
        let mut last_packet = None;
        for &(number, bytes) in losses {
            delivery.lost += u64::from(bytes);
            if let Some(packet) = self.packets.remove(number) {
                last_packet = Some((number, packet));
            }
        }
        for &(number, _) in acks {
            if let Some(packet) = self.packets.remove(number)
                && self.acknowledged(now, number, packet, conservative, &mut delivery)
                && last_packet.is_none_or(|(last, _)| number >= last)
            {
                last_packet = Some((number, packet));
            }
        }
        if let Some((_, packet)) = last_packet {
            delivery.last_flight = packet.flight;
            delivery.last_limited = Some(packet.limited);
        }
        delivery.acked = self.total_acked - before;
        if delivery.acked != 0 {
            delivery.extra_acked = self.aggregation(
                now,
                round,
                bps.max(delivery.bandwidth),
                delivery.bandwidth > bps,
                delivery.acked,
                conservative,
            );
        }
        delivery
    }

    fn aggregation(
        &mut self,
        now: u64,
        round: u64,
        bps: u64,
        increased: bool,
        acked: u64,
        conservative: bool,
    ) -> u64 {
        if conservative && increased {
            let old = std::mem::take(&mut self.heights);
            for e in old.0 {
                let (epoch_bytes, elapsed) = e.detail;
                let expected = bytes_for(bps, elapsed);
                if epoch_bytes > expected {
                    // Hysteria records the recalculated historical events at round zero.
                    self.heights.observe(0, epoch_bytes - expected, e.detail);
                }
            }
        }
        let elapsed = now.saturating_sub(self.epoch_start.unwrap_or(now));
        let expected = bytes_for(bps, elapsed);
        let threshold = if conservative { 2 } else { 1 };
        if self.epoch_start.is_none() || self.epoch_bytes <= expected.saturating_mul(threshold) {
            self.epoch_start = Some(now);
            self.epoch_bytes = acked;
            if conservative {
                let point = if self.recent[0].bytes > 0 {
                    self.recent[0]
                } else {
                    self.recent[1]
                };
                // Once all older packets are complete, no future sample needs their ACK baseline.
                if self.candidates.len() >= 40_000 {
                    self.candidates.pop_front();
                }
                if self
                    .candidates
                    .back()
                    .is_none_or(|p| p.bytes != point.bytes)
                {
                    self.candidates.push_back(point);
                }
            }
            return 0;
        }
        self.epoch_bytes += acked;
        let extra = self.epoch_bytes.saturating_sub(expected);
        self.heights
            .observe(round, extra, (self.epoch_bytes, elapsed));
        extra
    }
}

#[cfg(all(test, windows))]
#[test]
fn active_history_cannot_be_replaced_by_a_new_rtt_sample() {
    for long in [false, true] {
        let mut sampler = Sampler::default();
        sampler.configure_upload_history(long);
        sampler.sent(1, 0, 9, 1420, false);
        sampler.configure_upload_history(!long);
        let sample = sampler.packets.remove(9).expect("pending packet");
        assert_eq!(sample.sent.bytes, 1420);
    }
}
