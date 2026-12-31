// SPDX-License-Identifier: MIT
// Adapted from apernet/hysteria under MIT. See NOTICE.md.
mod delay;
mod sampler;
use delay::{DelayStep, Recheck};
use sampler::{Sampler, Window, bytes_for, rate};
use std::io;

#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub enum Profile {
    Conservative,
    #[default]
    Standard,
    Aggressive,
}
impl Profile {
    pub fn parse(name: &str) -> io::Result<Self> {
        match name {
            "conservative" => Ok(Self::Conservative),
            "" | "standard" => Ok(Self::Standard),
            "aggressive" => Ok(Self::Aggressive),
            _ => Err(crate::invalid("unknown Hysteria2 BBR profile")),
        }
    }
    fn tuning(self) -> Tuning {
        match self {
            Self::Conservative => Tuning {
                startup_pacing: 2.25,
                startup_window: 1.75,
                bandwidth_window: 1.75,
                plateau_rounds: 2,
            },
            Self::Standard => Tuning {
                startup_pacing: 2.885,
                startup_window: 2.0,
                bandwidth_window: 2.0,
                plateau_rounds: 3,
            },
            Self::Aggressive => Tuning {
                startup_pacing: 3.0,
                startup_window: 2.25,
                bandwidth_window: 2.5,
                plateau_rounds: 4,
            },
        }
    }
}

struct Tuning {
    startup_pacing: f64,
    startup_window: f64,
    bandwidth_window: f64,
    plateau_rounds: u8,
}

#[derive(Clone, Copy, PartialEq, Debug)]
enum Phase {
    Startup,
    Drain,
    ProbeBw,
    ProbeRtt,
}
#[derive(Clone, Copy, PartialEq, Debug)]
enum Recovery {
    Off,
    Conservation,
    Growth,
}

const NS: u64 = 1_000_000_000;
#[cfg(feature = "datagram-probe")]
const LOCAL_PROBE_RTT: u64 = 2 * NS / 1000;
#[cfg(feature = "datagram-probe")]
const DATAGRAM_PROBE_PACKETS: u64 = 8;
const PACING_CYCLE: [f64; 8] = [1.25, 0.75, 1., 1., 1., 1., 1., 1.];

#[derive(Clone)]
pub(super) struct Sender {
    profile: Profile,
    phase: Phase,
    sampler: Sampler,
    max_bw: Window<()>,
    min_rtt: Option<(u64, u64)>, // minimum RTT, observation time
    delay_step: Option<DelayStep>,
    next_delay_probe: u64,
    transport_min_rtt: Option<u64>,
    round: u64,
    round_end: Option<u64>,
    previous_bw: u64,
    plateau: u8,
    full: bool,
    last_limited: bool,
    saw_unlimited: bool,
    overshoot_loss: Option<u64>,
    round_loss_events: u32,
    round_bytes_lost: u64,
    mtu: u64,
    cwnd: u64,
    upload_window: u64,
    pacing_bps: u64,
    pacing_gain: f64,
    cwnd_gain: f64,
    cycle: usize,
    cycle_start: u64,
    probe_exit: Option<u64>,
    probe_round: bool,
    #[cfg(feature = "datagram-probe")]
    periodic_probe: bool,
    from_idle: bool,
    recovery: Recovery,
    recovery_end: u64,
    recovery_window: u64,
    random: fastrand::Rng,
    #[cfg(test)]
    draws: std::collections::VecDeque<usize>,
}

impl Sender {
    pub fn new(profile: Profile, mtu: u16) -> Self {
        let mtu = u64::from(mtu);
        let tuning = profile.tuning();
        Self {
            profile,
            phase: Phase::Startup,
            sampler: Sampler::default(),
            max_bw: Window::default(),
            min_rtt: None,
            delay_step: None,
            next_delay_probe: 0,
            transport_min_rtt: None,
            round: 0,
            round_end: None,
            previous_bw: 0,
            plateau: 0,
            full: false,
            last_limited: false,
            saw_unlimited: false,
            overshoot_loss: (profile == Profile::Conservative).then_some(0),
            round_loss_events: 0,
            round_bytes_lost: 0,
            mtu,
            cwnd: 32 * mtu,
            upload_window: 0,
            pacing_bps: 0,
            pacing_gain: tuning.startup_pacing,
            cwnd_gain: tuning.startup_window,
            cycle: 0,
            cycle_start: 0,
            probe_exit: None,
            probe_round: false,
            #[cfg(feature = "datagram-probe")]
            periodic_probe: false,
            from_idle: false,
            recovery: Recovery::Off,
            recovery_end: 0,
            recovery_window: 20_000 * mtu,
            random: fastrand::Rng::new(),
            #[cfg(test)]
            draws: Default::default(),
        }
    }
    pub(crate) fn can_start_upload(&self) -> bool {
        self.phase == Phase::Startup
            && self.recovery == Recovery::Off
            && self.sampler.total_acked < self.mtu * 64
    }

    // The sample only seeds the sender's initial budget. Normal delivery
    // samples still determine when Startup ends and the long-term rate.
    pub(crate) fn start_upload(&mut self, bps: u64) {
        let Some(rtt) = self.transport_min_rtt else {
            return;
        };
        let initial = bytes_for(bps, rtt).min(1024 * self.mtu);
        if self.can_start_upload() && initial > self.cwnd {
            self.cwnd = initial;
            self.upload_window = initial;
            self.pacing_bps = self.pacing_bps.max(rate(initial, rtt));
        }
    }

    pub(crate) fn cancel_upload_start(&mut self) {
        if self.upload_window == 0 {
            return;
        }
        self.upload_window = 0;
        // Withdraw only the unconfirmed estimate. Keep the delivery rate
        // that was already measured by the ordinary BBR sampler.
        let base = 32 * self.mtu;
        self.cwnd = self.cwnd.min(self.target(self.cwnd_gain).max(base));
        let target = (self.pacing_gain * self.max_bw.best() as f64) as u64;
        self.pacing_bps = self
            .pacing_bps
            .min(target.max(rate(base, self.rtt_value())));
    }

    pub fn sent(&mut self, now: u64, prior_flight: u64, number: u64, size: u16) {
        if prior_flight == 0 && self.sampler.limited_until.is_some() {
            self.from_idle = true;
        }
        self.sampler.sent(
            now,
            prior_flight,
            number,
            u64::from(size),
            self.profile == Profile::Conservative,
        );
    }
    pub fn app_limited(&mut self, flight: u64) {
        if flight < self.window() {
            self.sampler.limited_until = Some(self.sampler.last_sent);
        }
    }
    #[cfg(windows)]
    pub fn configure_upload_history(&mut self, min_rtt: std::time::Duration) {
        self.sampler
            .configure_upload_history(min_rtt >= std::time::Duration::from_millis(10));
    }
    pub fn rtt(&mut self, ns: u64) {
        if ns > 0 {
            self.transport_min_rtt = Some(self.transport_min_rtt.map_or(ns, |old| old.min(ns)));
        }
    }
    fn rtt_value(&self) -> u64 {
        self.min_rtt
            .map(|(rtt, _)| rtt)
            .or(self.transport_min_rtt)
            .unwrap_or(NS / 10)
    }
    fn target(&self, gain: f64) -> u64 {
        let bdp = bytes_for(self.max_bw.best(), self.rtt_value());
        let target = (gain * bdp as f64) as u64;
        if target == 0 {
            (gain * (32 * self.mtu) as f64) as u64
        } else {
            target
        }
        .max(4 * self.mtu)
    }
    pub fn pacing(&self) -> u64 {
        if self.pacing_bps > 0 {
            return self.pacing_bps;
        }
        (self.profile.tuning().startup_pacing * rate(32 * self.mtu, self.rtt_value()) as f64) as u64
    }
    pub fn window(&self) -> u64 {
        if self.phase == Phase::ProbeRtt {
            4 * self.mtu
        } else if self.recovery != Recovery::Off {
            self.cwnd.min(self.recovery_window)
        } else {
            self.cwnd
        }
    }
    #[cfg(feature = "datagram-probe")]
    pub(super) fn cancel_datagram_probe(&mut self) {
        self.periodic_probe = false;
    }

    #[cfg(feature = "datagram-probe")]
    /// A small periodic flight costs a large fraction of a busy local UDP
    /// flow. Drain to four MTUs and observe a fresh round first. Only the
    /// current backlog may use the extra room, never a later STREAM poll.
    pub(super) fn datagram_window(&self) -> Option<u64> {
        if self.phase != Phase::ProbeRtt
            || !self.periodic_probe
            || self.probe_exit.is_none()
            || !self.probe_round
            || self.profile != Profile::Standard
            || !self.full
            || self.recovery != Recovery::Off
            || self.round_loss_events != 0
            || self.rtt_value() > LOCAL_PROBE_RTT
            || bytes_for(self.max_bw.best(), LOCAL_PROBE_RTT) < DATAGRAM_PROBE_PACKETS * self.mtu
        {
            return None;
        }
        Some(self.cwnd.min(DATAGRAM_PROBE_PACKETS * self.mtu))
    }
    pub fn mtu(&mut self, new_mtu: u16) {
        let new = u64::from(new_mtu);
        let old = self.mtu;
        self.mtu = new;
        #[cfg(feature = "datagram-probe")]
        {
            self.periodic_probe = false;
        }
        self.cwnd = if self.cwnd == old * 4 {
            4 * new
        } else if self.cwnd == old * 32 {
            32 * new
        } else {
            self.cwnd.clamp(new * 4, new * 20_000)
        };
        self.recovery_window = self.recovery_window.clamp(4 * new, 20_000 * new);
    }
    fn enter_probe_bw(&mut self, now: u64) {
        let select = self.random.usize(0..10_000) % 7;
        #[cfg(test)]
        let select = self.draws.pop_front().unwrap_or(select);
        self.cycle = if select == 0 { 0 } else { select + 1 };
        self.phase = Phase::ProbeBw;
        self.cwnd_gain = self.profile.tuning().bandwidth_window;
        self.pacing_gain = PACING_CYCLE[self.cycle];
        self.cycle_start = now;
    }
    fn cycle(&mut self, now: u64, prior: u64, flight: u64, lost: bool) {
        let mut advance = now.saturating_sub(self.cycle_start) > self.rtt_value();
        if self.pacing_gain > 1.0 && !lost && prior < self.target(self.pacing_gain) {
            advance = false;
        }
        if self.pacing_gain < 1.0 && flight <= self.target(1.) {
            advance = true;
        }
        if advance {
            self.cycle = (self.cycle + 1) % PACING_CYCLE.len();
            self.cycle_start = now;
            if self.profile == Profile::Conservative
                && self.pacing_gain < 1.0
                && PACING_CYCLE[self.cycle] == 1.0
                && flight > self.target(1.)
            {
                return;
            }
            self.pacing_gain = PACING_CYCLE[self.cycle];
        }
    }
    fn update_recovery(&mut self, largest: u64, losses: bool, round_start: bool) {
        if !self.full {
            return;
        }
        if losses {
            self.recovery_end = self.sampler.last_sent;
        }
        if self.recovery == Recovery::Off {
            if losses {
                self.recovery = Recovery::Conservation;
                self.recovery_window = 0;
                self.round_end = Some(self.sampler.last_sent);
            }
        } else if !losses && largest > self.recovery_end {
            self.recovery = Recovery::Off;
        } else if self.recovery == Recovery::Conservation && round_start {
            self.recovery = Recovery::Growth;
        }
    }
    fn recovery_budget(&mut self, flight: u64, acked: u64, lost: u64) {
        if self.recovery == Recovery::Off {
            return;
        }
        let minimum = (flight + acked).max(4 * self.mtu);
        if self.recovery_window == 0 {
            self.recovery_window = minimum;
            return;
        }
        self.recovery_window = self.recovery_window.checked_sub(lost).unwrap_or(self.mtu);
        if self.recovery == Recovery::Growth {
            self.recovery_window += acked;
        }
        self.recovery_window = self.recovery_window.max(minimum);
    }
    fn update_rate(&mut self, lost: u64) {
        if self.max_bw.best() == 0 {
            return;
        }
        let target = (self.pacing_gain * self.max_bw.best() as f64) as u64;
        if self.full {
            self.pacing_bps = target;
            return;
        }
        if self.pacing_bps == 0
            && let Some(rtt) = self.transport_min_rtt
        {
            self.pacing_bps = rate(32 * self.mtu, rtt);
            return;
        }
        if let Some(total) = &mut self.overshoot_loss {
            *total += lost;
            if self.pacing_bps > target
                && *total > 0
                && (self.saw_unlimited || *total > 32 * self.mtu)
            {
                self.pacing_bps = target.max(rate(32 * self.mtu, self.rtt_value()));
                self.overshoot_loss = None;
            }
        }
        self.pacing_bps = self.pacing_bps.max(target);
    }
    fn update_probe_rtt(&mut self, now: u64, flight: u64, round_start: bool, expired: bool) {
        if expired && !self.from_idle && self.phase != Phase::ProbeRtt {
            #[cfg(feature = "datagram-probe")]
            {
                // Early path revalidation must retain the small flight until exit.
                self.periodic_probe = self.delay_step.is_none();
            }
            self.phase = Phase::ProbeRtt;
            self.pacing_gain = 1.;
            self.probe_exit = None;
        }
        self.from_idle = false;
        if self.phase != Phase::ProbeRtt {
            return;
        }
        self.sampler.limited_until = Some(self.sampler.last_sent);
        if let Some(exit) = self.probe_exit {
            self.probe_round |= round_start;
            if now >= exit && self.probe_round {
                if let Some((_, t)) = &mut self.min_rtt {
                    *t = now;
                }
                if self.full {
                    self.enter_probe_bw(now);
                } else {
                    self.phase = Phase::Startup;
                    let tuning = self.profile.tuning();
                    self.pacing_gain = tuning.startup_pacing;
                    self.cwnd_gain = tuning.startup_window;
                }
            }
        } else if flight < 4 * self.mtu + 1452 {
            self.probe_exit = Some(now + NS / 5);
            self.probe_round = false;
        }
    }

    pub fn event(&mut self, now: u64, prior: u64, acks: &[(u64, u16)], losses: &[(u64, u16)]) {
        let mut round_start = false;
        if let Some(&(last, _)) = acks.last() {
            if self.round_end.is_none_or(|end| last > end) {
                round_start = true;
                self.round += 1;
                self.round_end = Some(self.sampler.last_sent);
            }
            self.update_recovery(last, !losses.is_empty(), round_start);
        }
        let delivery = self.sampler.delivered(
            now,
            acks,
            losses,
            self.max_bw.best(),
            self.round,
            self.profile == Profile::Conservative,
        );
        let completed: u64 = acks.iter().chain(losses).map(|(_, b)| u64::from(*b)).sum();
        let flight = prior.saturating_sub(completed);
        if let Some(limited) = delivery.last_limited {
            self.last_limited = limited;
            self.saw_unlimited |= !limited;
        }
        let mut recheck = false;
        if !losses.is_empty() {
            self.delay_step = None;
        } else if let Some(sample) = delivery.min_rtt {
            match self.changed_delay(now, sample, delivery.last_flight, round_start) {
                Recheck::Wait => {}
                Recheck::Drain => recheck = true,
                Recheck::Restart(rtt) => {
                    self.restart_path(now, rtt);
                    return;
                }
            }
        }
        if delivery.acked != 0 && (!delivery.bw_limited || delivery.bandwidth > self.max_bw.best())
        {
            self.max_bw.observe(self.round, delivery.bandwidth, ());
        }
        let mut expired = false;
        if let Some(rtt) = delivery.min_rtt {
            expired = self
                .min_rtt
                .is_some_and(|(_, t)| now.saturating_sub(t) > 10 * NS);
            if expired || self.min_rtt.is_none_or(|(old, _)| rtt < old) {
                self.min_rtt = Some((rtt, now));
            }
        }
        if !losses.is_empty() {
            self.cancel_upload_start();
            self.round_loss_events += 1;
            self.round_bytes_lost += delivery.lost;
        }
        if self.phase == Phase::ProbeBw {
            self.cycle(now, prior, flight, !losses.is_empty());
        }
        if round_start && !self.full && !self.last_limited {
            if self.max_bw.best() >= (self.previous_bw as f64 * 1.25) as u64 {
                self.previous_bw = self.max_bw.best();
                self.plateau = 0;
                if self.profile == Profile::Aggressive {
                    self.sampler.heights = Window::default();
                }
            } else {
                self.plateau += 1;
                self.full = self.plateau >= self.profile.tuning().plateau_rounds
                    || (self.round_loss_events >= 8
                        && delivery.last_flight > 0
                        && self.round_bytes_lost > (delivery.last_flight as f64 * 0.02) as u64);
            }
        }
        if self.full && self.phase == Phase::Startup {
            self.phase = Phase::Drain;
            self.pacing_gain = 1. / self.profile.tuning().startup_pacing;
        }
        if self.phase == Phase::Drain && flight <= self.target(1.) {
            self.enter_probe_bw(now);
        }
        self.update_probe_rtt(now, flight, round_start, expired || recheck);
        self.update_rate(delivery.lost);
        if self.phase != Phase::ProbeRtt {
            let mut target = self.target(self.cwnd_gain);
            if self.full {
                target += self.sampler.heights.best();
                self.cwnd = target.min(self.cwnd + delivery.acked);
            } else {
                if self.profile == Profile::Aggressive {
                    target += delivery.extra_acked;
                }
                // Grow with actual ACKs until the first measured flight is delivered.
                if self.cwnd < target
                    || self.sampler.total_acked < (self.mtu * 32).max(self.upload_window)
                {
                    self.cwnd += delivery.acked;
                }
            }
            self.cwnd = self.cwnd.clamp(4 * self.mtu, 20_000 * self.mtu);
        }
        if self.upload_window != 0 && (self.sampler.total_acked >= self.upload_window || self.full)
        {
            self.upload_window = 0;
        }
        self.recovery_budget(flight, delivery.acked, delivery.lost);
        if round_start {
            self.round_loss_events = 0;
            self.round_bytes_lost = 0;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::Value;

    #[cfg(feature = "datagram-probe")]
    #[test]
    fn datagrams_keep_the_initial_probe_round_and_recovery_window() {
        let mut s = Sender::new(Profile::Standard, 1200);
        s.full = true;
        s.min_rtt = Some((160_000, 1));
        s.max_bw.observe(0, 256_000_000, ());
        s.enter_probe_bw(1);
        assert_eq!(s.datagram_window(), None);
        s.update_probe_rtt(10 * NS, 96_000, true, true);
        assert_eq!(s.window(), 4800);
        assert_eq!(s.datagram_window(), None);
        s.update_probe_rtt(10 * NS + 1, 4000, true, false);
        assert_eq!(s.datagram_window(), None);
        s.update_probe_rtt(10 * NS + 2, 4000, false, false);
        assert_eq!(s.datagram_window(), None);
        s.update_probe_rtt(10 * NS + 3, 4000, true, false);
        let exit = s.probe_exit;
        assert_eq!(s.datagram_window(), Some(9600));
        assert_eq!(s.window(), 4800);
        s.cwnd = 7000;
        assert_eq!(s.datagram_window(), Some(7000));
        s.update_recovery(1, true, false);
        assert_eq!(s.datagram_window(), None);
        s.update_recovery(2, false, true);
        assert_eq!(s.datagram_window(), Some(7000));
        assert_eq!(s.probe_exit, exit);
        s.update_probe_rtt(exit.unwrap(), 4000, true, false);
        assert_eq!(s.phase, Phase::ProbeBw);
        assert_eq!(s.datagram_window(), None);
    }

    #[cfg(feature = "datagram-probe")]
    #[test]
    fn probe_respects_profile_loss_path_rate_and_mtu_changes() {
        let mut s = Sender::new(Profile::Standard, 1200);
        s.full = true;
        s.min_rtt = Some((200_000, 1));
        s.max_bw.observe(0, 240_000_000, ());
        s.update_probe_rtt(10 * NS, 4000, true, true);
        s.update_probe_rtt(10 * NS + 1, 4000, true, false);
        assert_eq!(s.datagram_window(), Some(9600));
        for mode in [Profile::Conservative, Profile::Aggressive] {
            s.profile = mode;
            assert_eq!(s.datagram_window(), None);
        }
        s.profile = Profile::Standard;
        s.min_rtt = Some((3_000_000, 1));
        assert_eq!(s.datagram_window(), None);
        s.min_rtt = Some((200_000, 1));
        s.max_bw = Window::default();
        s.max_bw.observe(1, 5_000_000, ());
        assert_eq!(s.datagram_window(), None);
        s.max_bw.observe(2, 240_000_000, ());
        s.full = false;
        assert_eq!(s.datagram_window(), None);
        s.full = true;
        s.round_loss_events = 1;
        assert_eq!(s.datagram_window(), None);
        s.round_loss_events = 0;
        assert_eq!(s.datagram_window(), Some(9600));
        let mut other = s.clone();
        other.cancel_datagram_probe();
        assert_eq!(other.datagram_window(), None);
        s.mtu(1452);
        assert_eq!(s.datagram_window(), None);
    }

    #[test]
    fn limited_rounds_can_expire_ack_height_without_expiring_bandwidth() {
        let mut s = Sender::new(Profile::Standard, 1200);
        const RTT: u64 = 250_000;
        const RATE: u64 = 320_000_000;
        const OLD: u64 = 120_000;
        s.full = true;
        s.min_rtt = Some((RTT, 1));
        s.max_bw.observe(0, RATE, ());
        s.sampler.heights.observe(0, OLD, (OLD, 0));
        s.enter_probe_bw(1);
        s.cwnd = s.target(s.cwnd_gain) + OLD;

        // A single ACK per epoch starts it without feeding the height filter.
        // On the last round, allow a second packet in the same flight.
        for n in 1..=11 {
            let time = n * 10_000_000;
            s.app_limited(0);
            s.sent(time, 0, n, 64);
            if n == 11 {
                s.sent(time, 64, n + 1, 64);
            }
            s.event(time + RTT, if n == 11 { 128 } else { 64 }, &[(n, 64)], &[]);
            assert_eq!(s.round, n);
            assert!(s.last_limited);
            assert_eq!(s.sampler.heights.best(), OLD);
            assert_eq!(s.max_bw.best(), RATE);
        }
        // A distinct ACK frame at the same timestamp has zero expected bytes.
        // Its packet still belongs to the last delivery round.
        s.event(110_000_000 + RTT, 64, &[(12, 64)], &[]);
        assert_eq!(s.round, 11);
        assert!(s.last_limited);
        assert_eq!(s.max_bw.best(), RATE);
        assert_eq!(s.rtt_value(), RTT);
        assert_eq!(s.sampler.heights.best(), 128);
        assert_eq!(s.window(), s.target(s.cwnd_gain) + 128);
        assert_eq!(s.recovery, Recovery::Off);

        // A subsequent unrestricted delivery after a pause can replace the
        // stale bandwidth estimate. Loss must still enter recovery.
        s.sent(400_000_000, 0, 13, 1200);
        s.event(400_000_000 + RTT, 1200, &[(13, 1200)], &[]);
        assert!(!s.last_limited);
        assert_eq!(s.max_bw.best(), rate(1200, RTT));
        s.sent(401_000_000, 0, 14, 1200);
        s.sent(401_000_000, 1200, 15, 1200);
        s.event(401_000_000 + RTT, 2400, &[(15, 1200)], &[(14, 1200)]);
        assert_ne!(s.recovery, Recovery::Off);
        assert!(s.window() >= 4 * s.mtu);
    }

    #[test]
    fn ack_height_distinguishes_candidate_expiry_from_a_reset() {
        let mut w = Window::<()>::default();
        for (round, height) in [(1, 1000), (4, 600), (10, 400), (11, 80)] {
            w.observe(round, height, ());
        }
        assert_eq!(w.best(), 1000);
        w.observe(12, 50, ());
        assert_eq!(w.best(), 600);
        w.observe(15, 40, ());
        assert_eq!(w.best(), 400);
        w.observe(26, 10, ());
        assert_eq!(w.best(), 10);
    }

    #[test]
    fn sing_quic_reference_trace() {
        let fixture: Value =
            serde_json::from_slice(include_bytes!("../../tests/bbr_reference/trace.json")).unwrap();
        for name in ["conservative", "standard", "aggressive"] {
            let mut feedback =
                crate::congestion::feedback::Feedback::new(Profile::parse(name).unwrap(), 1200);
            feedback.sender.rtt(40_000_000);
            feedback.sender.draws = fixture["draws"]
                .as_array()
                .unwrap()
                .iter()
                .map(|n| n.as_u64().unwrap() as usize)
                .collect();
            let mut acks = Vec::new();
            let mut losses = Vec::new();
            let mut expected = fixture["states"][name].as_array().unwrap().iter();
            for (i, e) in fixture["steps"].as_array().unwrap().iter().enumerate() {
                let v = |index: usize| e[index].as_u64().unwrap();
                match e[0].as_str().unwrap() {
                    "sent" => feedback.sent(v(1), v(3), v(4) as u16),
                    "acked" => acks.push((v(1), v(2) as u16)),
                    "lost" => losses.push((v(1), v(2) as u16)),
                    "mtu" => feedback.sender.mtu(v(1) as u16),
                    "app" => feedback.sender.app_limited(v(1)),
                    "event" => {
                        // Feed the adapter in htrio's actual callback order: ACK batch end,
                        // loss detection for the same ACK, then the congestion-window query.
                        let acked_bytes: u64 = acks.iter().map(|(_, n)| u64::from(*n)).sum();
                        for (number, bytes) in acks.drain(..) {
                            feedback.acked(v(1), number, bytes);
                        }
                        feedback.end_acks(v(1), v(2) - acked_bytes, false);
                        for (number, bytes) in losses.drain(..) {
                            feedback.lost(v(1), number, bytes);
                        }
                        feedback.finish();
                    }
                    "state" => {
                        let s = &feedback.sender;
                        let observed = [
                            s.window(),
                            s.pacing(),
                            u64::from(s.phase == Phase::Startup),
                            u64::from(s.recovery != Recovery::Off),
                        ];
                        assert_eq!(
                            serde_json::json!(observed),
                            *expected.next().unwrap(),
                            "{name} step {i}, phase {:?}",
                            s.phase
                        );
                    }
                    _ => panic!("invalid fixture step"),
                }
            }
            assert!(expected.next().is_none());
        }
    }
}
