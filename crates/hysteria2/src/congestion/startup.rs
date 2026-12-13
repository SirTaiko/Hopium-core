//! Measure one initial flight on an authenticated, high-RTT upload. No extra
//! packets or increase in the congestion window before feedback arrives.
use std::time::Duration;

use crate::bbr::Sender;

// Leave space for control frames in the initial 32-packet window. Two
// separate intervals must both support the measured rate.
const HALF: usize = 14;
const SAMPLES: usize = HALF * 2;
const MIN_RTT: Duration = Duration::from_millis(40);
const MAX_SPAN_NS: u64 = 12_000_000;
pub(super) const PROBE_BYTES_PER_SEC: u64 = 12_000_000;

// Times are nanoseconds relative to the transport epoch. Several packet
// callbacks can belong to a single ACK. Exclude its whole initial group.
#[derive(Clone, Default)]
struct Interval {
    first_sent: u64,
    first_ack: u64,
    last_sent: u64,
    last_ack: u64,
    ack_groups: u8,
    bytes: u64,
}

impl Interval {
    fn record(&mut self, now: u64, sent: u64, bytes: u16) {
        if self.ack_groups == 0 {
            self.first_sent = sent;
            self.first_ack = now;
        }
        if now != self.last_ack {
            self.ack_groups += 1;
        }
        if now > self.first_ack {
            self.bytes += u64::from(bytes);
        }
        self.last_ack = now;
        self.last_sent = sent;
    }

    fn bps(&self) -> u64 {
        // Limit ACK compression by the actual send interval, and reject
        // samples without independent timestamps on both paths.
        if self.ack_groups < 3 || self.last_sent <= self.first_sent {
            return 0;
        }
        let elapsed = (self.last_sent - self.first_sent).max(self.last_ack - self.first_ack);
        self.bytes * 8_000_000_000 / elapsed.max(1_000_000)
    }
}

#[derive(Default, Clone)]
pub(super) struct Probe {
    start: u64,
    sent: usize,
    acked: usize,
    last_number: Option<u64>,
    samples: [Interval; 2],
    whole: Interval,
}

impl Probe {
    pub(super) fn active(&self) -> bool {
        self.sent != 0
    }

    pub(super) fn pacing(&self) -> bool {
        self.active() && self.sent < SAMPLES && self.acked == 0
    }

    // Only count nearly full data packets. Padded MTU discovery probes
    // are larger than the current MTU and must not start a measurement.
    pub(super) fn sent(&mut self, now: u64, bytes: u16, mtu: u16, rtt: Duration) -> bool {
        if rtt < MIN_RTT {
            return false;
        }
        if self.active() && self.sent < SAMPLES && now.saturating_sub(self.start) > MAX_SPAN_NS {
            return false;
        }
        if self.sent < SAMPLES && bytes <= mtu && bytes >= mtu.saturating_sub(64) {
            if !self.active() {
                self.start = now;
            }
            self.sent += 1;
        }
        true
    }

    pub(super) fn ack(&mut self, now: u64, sent: u64, number: u64, bytes: u16, mtu: u16) -> bool {
        if !self.active()
            || self.acked == SAMPLES
            || sent < self.start
            || bytes > mtu
            || bytes < mtu.saturating_sub(64)
        {
            return true;
        }
        if self.sent < SAMPLES
            || sent - self.start > MAX_SPAN_NS
            || self.last_number.is_some_and(|last| number <= last)
        {
            return false;
        }
        self.last_number = Some(number);
        self.samples[self.acked / HALF].record(now, sent, bytes);
        self.whole.record(now, sent, bytes);
        self.acked += 1;
        true
    }

    pub(super) fn complete(&self) -> bool {
        self.acked == SAMPLES
    }

    pub(super) fn apply(&self, sender: &mut Sender) {
        // A stall exactly at the boundary can be invisible in both halves.
        let bps = self.samples[0]
            .bps()
            .min(self.samples[1].bps())
            .min(self.whole.bps())
            .min(64_000_000);
        if bps >= 16_000_000 {
            sender.start_upload(bps);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::BbrProfile;

    const MTU: u16 = 1400;
    const RTT: Duration = Duration::from_millis(170);

    fn flight() -> Probe {
        let mut p = Probe::default();
        for n in 0..SAMPLES as u64 {
            assert!(p.sent(1 + n * 125_000, MTU, MTU, RTT));
        }
        assert!(!p.pacing());
        p
    }

    fn result(ack_step: u64, group: u64, rtt: Duration) -> u64 {
        let mut p = flight();
        let mut sender = Sender::new(BbrProfile::Standard, MTU);
        sender.rtt(rtt.as_nanos() as u64);
        for n in 0..SAMPLES as u64 {
            let time = rtt.as_nanos() as u64 + 1 + (n / group) * group * ack_step;
            assert!(p.ack(time, n * 125_000 + 1, n, MTU, MTU));
        }
        assert!(p.complete());
        p.apply(&mut sender);
        sender.window()
    }

    #[test]
    fn only_a_dense_flight_of_full_size_packets_is_eligible() {
        let mut p = Probe::default();
        assert!(p.sent(1, MTU + 64, MTU, RTT));
        assert!(p.sent(2, 160, MTU, RTT));
        assert!(!p.active());
        assert!(!p.sent(3, MTU, MTU, Duration::from_millis(1)));
        assert!(p.sent(5, MTU, MTU, RTT));
        assert!(p.pacing());
        assert!(!p.sent(MAX_SPAN_NS + 6, MTU, MTU, RTT));
        let mut p = flight();
        assert!(p.ack(170_000_001, 1, 10, MTU, MTU));
        assert!(!p.pacing());
        assert!(!p.ack(170_125_001, 125_001, 9, MTU, MTU));
    }

    #[test]
    fn a_single_ack_or_a_slow_path_cannot_raise_the_window() {
        let initial = 32 * u64::from(MTU);
        assert_eq!(result(125_000, 28, RTT), initial);
        assert_eq!(result(1_200_000, 4, RTT), initial);
        assert_eq!(result(125_000, 4, RTT), 1_360_000);
        assert_eq!(
            result(125_000, 4, Duration::from_secs(2)),
            1024 * u64::from(MTU)
        );
    }

    #[test]
    fn ack_compression_cannot_exceed_the_rate_of_transmission() {
        let mut sample = Interval::default();
        for i in 0..14 {
            sample.record(170_000_001 + i * 10_000, 1 + i * 2_000_000, MTU);
        }
        assert_eq!(sample.bps(), 5_600_000);
    }

    #[test]
    fn a_stall_between_the_halves_invalidates_the_fast_estimate() {
        let mut p = flight();
        let mut sender = Sender::new(BbrProfile::Standard, MTU);
        sender.rtt(170_000_000);
        for n in 0..SAMPLES as u64 {
            let sent = 1 + n * 125_000;
            let delay = if n < HALF as u64 {
                170_000_000
            } else {
                270_000_000
            };
            assert!(p.ack(sent + delay, sent, n, MTU, MTU));
        }
        assert!(p.complete());
        p.apply(&mut sender);
        assert_eq!(sender.window(), 32 * u64::from(MTU));
    }
}
