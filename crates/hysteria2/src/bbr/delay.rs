//! Guarded RTT revalidation on a live QUIC path.
use super::{NS, Phase, Profile, Recovery, Sender, Window, rate};

const MS: u64 = NS / 1000;
const MIN_DELAY: u64 = 12 * MS;
const MIN_OBSERVATION: u64 = 100 * MS;

// A large RTT increase may indicate a new propagation delay even if
// the peer address has not changed. A full flight alone is not proof.
#[derive(Clone, Copy)]
pub(super) struct DelayStep {
    since: u64,
    round: u64,
    floor: u64,
    // A qualifying RTT sample from a small flight has already been seen.
    light: bool,
    // While draining, `since` is the send-time cutoff for fresh samples.
    probing: bool,
}

#[derive(Debug, PartialEq)]
pub(super) enum Recheck {
    Wait,
    Drain,
    Restart(u64),
}

impl Sender {
    /// Re-evaluate only sustained changes. All times are in nanoseconds.
    /// No change to Quinn's RTT estimator, loss detection or stream credit.
    pub(super) fn changed_delay(
        &mut self,
        now: u64,
        sample: u64,
        flight: u64,
        round_start: bool,
    ) -> Recheck {
        let Some((old, _)) = self.min_rtt else {
            return Recheck::Wait;
        };
        if sample < MIN_DELAY
            || sample / 4 < old
            || self.recovery != Recovery::Off
            || self.round_loss_events != 0
        {
            self.delay_step = None;
            return Recheck::Wait;
        }

        let light = flight > 0 && flight <= 8 * self.mtu;
        if let Some(p) = self.delay_step
            && p.probing
        {
            // Validate with a packet transmitted *after* entering ProbeRTT.
            // If delay vanished with the queue, leave ordinary BBR in charge.
            if self.phase != Phase::ProbeRtt {
                self.delay_step = None;
            } else if light && now.saturating_sub(sample) >= p.since {
                self.delay_step = None;
                if sample >= p.floor / 2 {
                    return Recheck::Restart(sample);
                }
            }
            return Recheck::Wait;
        }
        if self.phase == Phase::ProbeRtt {
            self.delay_step = None;
            return Recheck::Wait;
        }
        if self
            .delay_step
            .is_some_and(|p| now.saturating_sub(p.since) > p.floor.saturating_mul(6).max(NS / 4))
        {
            self.delay_step = None;
        }
        // A brief queue or a batch of delayed ACKs must not count as a
        // change. Require two further packet-timed rounds and active data.
        let p = self.delay_step.get_or_insert(DelayStep {
            since: now,
            round: self.round,
            floor: sample,
            light,
            probing: false,
        });
        p.floor = p.floor.min(sample);
        p.light |= light;
        if !round_start
            || self.last_limited
            || self.round.saturating_sub(p.round) < 2
            || now.saturating_sub(p.since) < p.floor.max(MIN_OBSERVATION)
        {
            return Recheck::Wait;
        }
        if p.light {
            return Recheck::Restart(p.floor);
        }
        // A continuously busy stream may never provide a small sample.
        // Ask BBR to drain first, without expiring its existing minimum.
        if self.full && !self.from_idle && now >= self.next_delay_probe {
            // Bound early probes on persistently queued paths.
            self.next_delay_probe = now.saturating_add(10 * NS);
            p.probing = true;
            p.since = now;
            return Recheck::Drain;
        }
        Recheck::Wait
    }

    pub(super) fn restart_path(&mut self, now: u64, rtt: u64) {
        // Never combine the old rate with the new RTT. Keep the packet
        // history for later ACKs and losses, and do not increase cwnd here.
        self.delay_step = None;
        self.min_rtt = Some((rtt, now));
        self.max_bw = Window::default();
        self.sampler.reset_aggregation();
        self.previous_bw = 0;
        self.plateau = 0;
        self.full = false;
        self.saw_unlimited = false;
        self.overshoot_loss = (self.profile == Profile::Conservative).then_some(0);
        self.cwnd = self.window().min(32 * self.mtu);
        self.probe_exit = None;
        self.probe_round = false;
        self.phase = Phase::Startup;
        let tuning = self.profile.tuning();
        self.pacing_gain = tuning.startup_pacing;
        self.cwnd_gain = tuning.startup_window;
        self.upload_window = 0;
        self.pacing_bps = rate(self.cwnd, rtt);
        self.from_idle = false;
        self.round_bytes_lost = 0;
        self.round_loss_events = 0;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    const PROFILES: [Profile; 3] = [
        Profile::Standard,
        Profile::Conservative,
        Profile::Aggressive,
    ];

    fn short_path(profile: Profile) -> Sender {
        let mut s = Sender::new(profile, 1200);
        s.rtt(150_000);
        s.min_rtt = Some((170_000, 1));
        s.full = true;
        s.enter_probe_bw(1);
        s.cwnd = 240 * s.mtu;
        s.max_bw.observe(0, 5_000_000_000, ());
        s.pacing_bps = 5_000_000_000;
        s
    }

    #[test]
    fn large_delay_step_restarts_a_stale_model_without_reusing_lan_bandwidth() {
        for profile in PROFILES {
            let mut s = short_path(profile);
            let mut now = 1;
            for (i, sample) in [173_000_000, 170_000_000, 171_000_000]
                .into_iter()
                .enumerate()
            {
                let seq = i as u64 + 1;
                s.sent(now, 0, seq, 1200);
                if i == 2 {
                    // This packet is still in flight when the model changes.
                    s.sent(now + 1, 1200, seq + 1, 1200);
                }
                now += sample;
                let before = s.window();
                s.event(now, if i == 2 { 2400 } else { 1200 }, &[(seq, 1200)], &[]);
                if i < 2 {
                    assert_eq!(s.rtt_value(), 170_000);
                    assert!(s.full);
                } else {
                    assert!(s.window() <= before.min(32 * s.mtu));
                }
            }
            assert_eq!(s.phase, Phase::Startup);
            assert!(!s.full);
            assert_eq!(s.rtt_value(), 170_000_000);
            assert_eq!(s.transport_min_rtt, Some(150_000));
            assert_eq!(s.max_bw.best(), 0);
            assert_eq!(s.sampler.heights.best(), 0);
            assert_eq!(s.pacing(), rate(s.window(), s.rtt_value()));
            assert_eq!(s.sampler.total_acked, 3600);
            s.event(now + 1_000_000, 1200, &[(4, 1200)], &[]);
            assert_eq!(s.sampler.total_acked, 4800);
        }
    }

    #[test]
    fn a_single_delayed_flight_and_ack_compression_do_not_restart_bbr() {
        for profile in PROFILES {
            let mut s = short_path(profile);
            for n in 1..=8 {
                s.sent(n, (n - 1) * 1200, n, 1200);
            }
            for n in 1..=8 {
                s.event(170_000_000 + n, (9 - n) * 1200, &[(n, 1200)], &[]);
            }
            assert_eq!(s.round, 1);
            assert!(s.full);
            // A short sample invalidates evidence from the delayed batch.
            s.sent(171_000_000, 0, 9, 1200);
            s.event(171_150_000, 1200, &[(9, 1200)], &[]);
            assert!(s.delay_step.is_none());
            assert_eq!(s.rtt_value(), 150_000);
            assert!(s.full);
        }
    }

    #[test]
    fn loaded_path_requires_an_independent_low_flight_sample() {
        for profile in PROFILES {
            let mut s = short_path(profile);
            for round in 1..=3 {
                s.round = round;
                let act = s.changed_delay(round * 170_000_000, 170_000_000, 256 * 1200, true);
                assert_eq!(
                    act,
                    if round == 3 {
                        Recheck::Drain
                    } else {
                        Recheck::Wait
                    }
                );
            }
            assert!(s.full);
            s.update_probe_rtt(510_000_000, 100_000, true, true);
            assert_eq!(s.window(), 4 * s.mtu);
            assert_eq!(
                s.changed_delay(530_000_000, 170_000_000, 1200, true),
                Recheck::Wait
            );
            let mut queued = s.clone();
            assert_eq!(
                queued.changed_delay(710_000_000, 1_000_000, 1200, true),
                Recheck::Wait
            );
            assert!(queued.delay_step.is_none());
            assert_eq!(
                s.changed_delay(710_000_000, 171_000_000, 1200, true),
                Recheck::Restart(171_000_000)
            );
            s.restart_path(710_000_000, 171_000_000);
            assert_eq!(s.window(), 4 * s.mtu);
        }
    }

    #[test]
    fn loss_disarms_delay_recheck() {
        for profile in PROFILES {
            let mut s = short_path(profile);
            assert_eq!(
                s.changed_delay(900_000_000, 170_000_000, 1200, true),
                Recheck::Wait
            );
            assert!(s.delay_step.is_some());
            s.sent(901_000_000, 0, 100, 1200);
            s.event(902_000_000, 1200, &[], &[(100, 1200)]);
            assert!(s.delay_step.is_none());
            assert_eq!(s.phase, Phase::ProbeBw);
            assert!(s.full);
        }
    }

    #[test]
    fn short_queue_growth_sparse_data_and_expired_evidence_do_not_restart() {
        for profile in PROFILES {
            let mut s = short_path(profile);
            // Fast round progression during transient queue growth.
            for (round, ms) in [(1, 13), (2, 16), (3, 19), (4, 24)] {
                s.round = round;
                assert_eq!(
                    s.changed_delay(round * 20 * MS, ms * MS, 5 * s.mtu, true),
                    Recheck::Wait
                );
            }
            s.changed_delay(90 * MS, 2 * MS, s.mtu, true);
            assert!(s.delay_step.is_none());
            // Sparse acknowledgements alone cannot start a probe.
            s.last_limited = true;
            for round in 5..=12 {
                s.round = round;
                assert_eq!(
                    s.changed_delay(round * 40 * MS, 40 * MS, s.mtu, true),
                    Recheck::Wait
                );
            }
            s.last_limited = false;
            s.round = 13;
            assert_eq!(s.changed_delay(3 * NS, 40 * MS, s.mtu, true), Recheck::Wait);
            assert_eq!(s.delay_step.unwrap().round, 13);
            s.min_rtt = Some((11 * MS, 3 * NS));
            assert_eq!(s.changed_delay(4 * NS, 43 * MS, s.mtu, true), Recheck::Wait);
            assert!(s.delay_step.is_none());
        }
    }

    #[test]
    fn an_unconfirmed_probe_has_a_cooldown() {
        let mut s = short_path(Profile::Standard);
        for round in 1..=3 {
            s.round = round;
            s.changed_delay(round * 170 * MS, 170 * MS, 100 * s.mtu, true);
        }
        assert!(s.delay_step.unwrap().probing);
        s.update_probe_rtt(510 * MS, 0, true, true);
        // Draining halved the observed delay. Retain the old model.
        assert_eq!(
            s.changed_delay(700 * MS, 60 * MS, s.mtu, true),
            Recheck::Wait
        );
        assert!(s.delay_step.is_none());
        #[cfg(feature = "datagram-probe")]
        {
            // The trigger is latched at entry. Clearing the delay step early
            // does not change validation into a periodic UDP probe.
            s.update_probe_rtt(705 * MS, 0, true, false);
            assert!(s.probe_round);
            assert_eq!(s.datagram_window(), None);
        }
        s.update_probe_rtt(750 * MS, 0, true, false);
        assert!(s.full);
        assert_eq!(s.phase, Phase::ProbeBw);
        for round in 4..=8 {
            s.round = round;
            assert_eq!(
                s.changed_delay(NS + round * 170 * MS, 170 * MS, 100 * s.mtu, true),
                Recheck::Wait
            );
        }
    }
}
