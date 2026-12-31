//! Negotiated Hysteria fixed-rate transmission over a QUIC per-path pacer.
//! QUIC uses its handshake controller until HTTP/3 auth selects profiled BBR or Brutal.
pub(crate) mod feedback;
mod startup;
use feedback::Feedback;
use quinn::congestion::{Controller, ControllerFactory, ControllerMetrics, NewRenoConfig};
use quinn_proto::{RttEstimator, SpaceId};
use std::sync::Mutex;
use std::{
    any::Any,
    io,
    sync::{
        Arc,
        atomic::{AtomicU8, AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};

#[cfg(feature = "server")]
pub(crate) const MAX_RATE: u64 = u32::MAX as u64 * 125_000;

pub(crate) fn bytes_per_second(mbps: u64) -> io::Result<u64> {
    u32::try_from(mbps)
        .map(|v| u64::from(v) * 125_000)
        .map_err(|_| crate::invalid("Hysteria2 rate exceeds protocol limits"))
}

const HANDSHAKE: u64 = u64::MAX;
// A dozen normal path MTUs cover approximately one 16 KiB TLS record.
// Quinn shortens the turn for a low pacing budget or many queued streams.
const MAX_STREAM_TURN: u8 = 12;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum CongestionControl {
    Bbr(crate::BbrProfile),
    Brutal { bytes_per_second: u64 },
}

pub(crate) struct Rate {
    probe: bool,
    selected: AtomicU64,
    stream_turn: AtomicU8,
    profile: crate::BbrProfile,
}
impl Rate {
    pub fn new(profile: crate::BbrProfile) -> Self {
        Self {
            profile,
            selected: AtomicU64::new(HANDSHAKE),
            stream_turn: AtomicU8::new(1),
            probe: false,
        }
    }
    pub fn for_upload(profile: crate::BbrProfile, limit: u64) -> Self {
        Self {
            probe: cfg!(any(target_os = "linux", windows))
                && limit == 0
                && profile != crate::BbrProfile::Conservative,
            ..Self::new(profile)
        }
    }
    pub fn set(&self, bytes_per_second: u64) {
        self.stream_turn.store(1, Ordering::Relaxed);
        self.selected.store(bytes_per_second, Ordering::Relaxed);
    }

    // A compatible peer cannot set our pacing rate or turn size.
    pub(crate) fn select_stream_turns(&self, compatible: bool) -> bool {
        let enabled = compatible
            && cfg!(target_os = "linux")
            && self.profile == crate::BbrProfile::Standard
            && self.get() == 0;
        let cap = if enabled { MAX_STREAM_TURN } else { 1 };
        self.stream_turn.store(cap, Ordering::Relaxed);
        tracing::debug!(cap, "Hysteria2 stream scheduler");
        enabled
    }

    fn get(&self) -> u64 {
        self.selected.load(Ordering::Relaxed)
    }
    pub fn control(&self) -> CongestionControl {
        match self.get() {
            0 | HANDSHAKE => CongestionControl::Bbr(self.profile),
            bytes_per_second => CongestionControl::Brutal { bytes_per_second },
        }
    }
}

impl ControllerFactory for Rate {
    fn build(self: Arc<Self>, now: Instant, mtu: u16) -> Box<dyn Controller> {
        let mut feedback = Feedback::new(self.profile, mtu);
        if self.probe {
            feedback.probe = Some(Box::default());
        }
        Box::new(Negotiated {
            feedback: Mutex::new(feedback),
            mode: self,
            handshake: Arc::new(NewRenoConfig::default()).build(now, mtu),
            epoch: now,
            counts: Default::default(),
            delivery: 1.0,
            rtt: Duration::ZERO,
            mtu,
        })
    }
}

#[derive(Default, Copy, Clone)]
struct Counts {
    second: u64,
    ack: u64,
    lost: u64,
}

struct Negotiated {
    mode: Arc<Rate>,
    handshake: Box<dyn Controller>,
    feedback: Mutex<Feedback>,
    epoch: Instant,
    counts: [Counts; 5],
    delivery: f64,
    rtt: Duration,
    mtu: u16,
}

impl Negotiated {
    fn nanos(epoch: Instant, now: Instant) -> u64 {
        // Zero is reserved for an absent sample in reference timestamp arithmetic.
        now.saturating_duration_since(epoch)
            .as_nanos()
            .min(u128::from(u64::MAX - 1)) as u64
            + 1
    }
    fn slot(&mut self, now: Instant) -> &mut Counts {
        let second = now.saturating_duration_since(self.epoch).as_secs();
        let pos = (second % self.counts.len() as u64) as usize;
        let slot = &mut self.counts[pos];
        if slot.second != second {
            *slot = Counts {
                second,
                ..Counts::default()
            };
        }
        slot
    }

    fn update_delivery(&mut self, now: Instant) {
        let second = now.saturating_duration_since(self.epoch).as_secs();
        let mut ack = 0;
        let mut lost = 0;
        for slot in &self.counts {
            if second.saturating_sub(slot.second) <= 5 {
                ack += slot.ack;
                lost += slot.lost;
            }
        }
        let total = ack + lost;
        self.delivery = if total < 50 {
            1.0
        } else {
            (ack as f64 / total as f64).max(0.8)
        };
    }

    #[cfg(feature = "datagram-probe")]
    // A queue of small unreliable frames may need several frames per
    // packet just to sustain the offered rate during a periodic RTT probe.
    // Demand at least a full ordinary probe flight already waiting. Keep
    // queues of large DATAGRAMs and STREAM-only polls on the normal window.
    fn packed_burst(&self, frames: usize, payload_bytes: usize) -> bool {
        let mtu = usize::from(self.mtu);
        frames >= 16 && payload_bytes >= 4 * mtu && payload_bytes <= frames.saturating_mul(mtu / 4)
    }

    fn paced_rate(&self) -> u64 {
        (self.mode.get() as f64 / self.delivery) as u64
    }
}

impl Controller for Negotiated {
    fn on_sent(&mut self, now: Instant, bytes: u64, last: u64) {
        if self.mode.get() == HANDSHAKE {
            self.handshake.on_sent(now, bytes, last);
        }
    }
    fn on_ack(
        &mut self,
        now: Instant,
        sent: Instant,
        bytes: u64,
        limited: bool,
        rtt: &RttEstimator,
    ) {
        self.rtt = rtt.get();
        let sender = &mut self.feedback.get_mut().unwrap().sender;
        sender.rtt(rtt.min().as_nanos().min(u128::from(u64::MAX)) as u64);
        match self.mode.get() {
            HANDSHAKE => {
                // Use the same eligibility as the adaptive upload probe.
                // No stream data enters the BBR sampler before negotiation.
                #[cfg(windows)]
                if self.mode.probe {
                    sender.configure_upload_history(rtt.min());
                }
                self.handshake.on_ack(now, sent, bytes, limited, rtt);
            }
            0 => {}
            _ => self.slot(now).ack += 1,
        }
    }
    fn on_packet_sent(&mut self, now: Instant, bytes: u16, number: u64, space: SpaceId) {
        if self.mode.get() == 0 && space == SpaceId::Data {
            let time = Self::nanos(self.epoch, now);
            let feedback = self.feedback.get_mut().unwrap();
            feedback.sent(time, number, bytes);
            if let Some(p) = &mut feedback.probe
                && (!feedback.sender.can_start_upload() || !p.sent(time, bytes, self.mtu, self.rtt))
            {
                feedback.probe = None;
            }
        }
    }
    fn on_packet_acked(
        &mut self,
        now: Instant,
        sent: Instant,
        bytes: u16,
        number: u64,
        space: SpaceId,
        _limited: bool,
        _rtt: &RttEstimator,
    ) {
        if self.mode.get() == 0 && space == SpaceId::Data {
            let time = Self::nanos(self.epoch, now);
            let epoch = self.epoch;
            let feedback = self.feedback.get_mut().unwrap();
            feedback.acked(time, number, bytes);
            if let Some(p) = &mut feedback.probe {
                let sent = Self::nanos(epoch, sent);
                if !p.ack(time, sent, number, bytes, self.mtu) {
                    feedback.probe = None;
                }
            }
        }
    }
    fn on_packet_lost(&mut self, now: Instant, bytes: u16, number: u64, space: SpaceId) {
        match self.mode.get() {
            0 if space == SpaceId::Data => {
                let time = Self::nanos(self.epoch, now);
                let feedback = self.feedback.get_mut().unwrap();
                feedback.probe = None;
                feedback.lost(time, number, bytes);
            }
            0 | HANDSHAKE => {}
            _ => self.slot(now).lost += 1,
        }
    }
    fn on_end_acks(&mut self, now: Instant, flight: u64, limited: bool, largest: Option<u64>) {
        match self.mode.get() {
            HANDSHAKE => self.handshake.on_end_acks(now, flight, limited, largest),
            0 => {
                let time = Self::nanos(self.epoch, now);
                self.feedback
                    .get_mut()
                    .unwrap()
                    .end_acks(time, flight, limited);
            }
            _ => self.update_delivery(now),
        }
    }
    fn on_ack_frame_complete(&mut self) {
        if self.mode.get() == 0 {
            self.feedback.get_mut().unwrap().finish();
        }
    }

    fn on_congestion_event(&mut self, now: Instant, sent: Instant, persistent: bool, lost: u64) {
        match self.mode.get() {
            HANDSHAKE => self
                .handshake
                .on_congestion_event(now, sent, persistent, lost),
            0 => {
                let feedback = self.feedback.get_mut().unwrap();
                feedback.probe = None;
                feedback.sender.cancel_upload_start();
                feedback.finish();
                #[cfg(feature = "datagram-probe")]
                if persistent || lost == 0 {
                    feedback.sender.cancel_datagram_probe();
                }
            }
            _ => self.update_delivery(now),
        }
    }
    fn on_mtu_update(&mut self, mtu: u16) {
        self.mtu = mtu;
        self.handshake.on_mtu_update(mtu);
        let feedback = self.feedback.get_mut().unwrap();
        if feedback.probe.as_ref().is_some_and(|p| p.active()) {
            feedback.probe = None;
        }
        feedback.sender.cancel_upload_start();
        feedback.sender.mtu(mtu);
    }
    fn window(&self) -> u64 {
        match self.mode.get() {
            HANDSHAKE => return self.handshake.window(),
            // Quinn counts the pending datagram in its admission test. The reference
            // permits sending one datagram whenever prior flight is below cwnd.
            0 => {
                let feedback = self.feedback.lock().unwrap();
                return feedback.sender.window().saturating_add(u64::from(self.mtu));
            }
            _ => {}
        }
        if self.rtt.is_zero() {
            return 10240;
        }
        // Keep two bandwidth-delay products in flight. Quinn tests the budget including
        // the next datagram, so retain room to send one packet even at very small RTT.
        let bdp = 2.0 * self.paced_rate() as f64 * self.rtt.as_secs_f64();
        (bdp as u64).saturating_add(u64::from(self.mtu) + 1)
    }

    #[cfg(feature = "datagram-probe")]
    fn datagram_window(&self, frames: usize, payload_bytes: usize) -> Option<u64> {
        if !cfg!(target_os = "linux")
            || self.mode.get() != 0
            || !self.packed_burst(frames, payload_bytes)
            || self.rtt.is_zero()
            || self.rtt > Duration::from_millis(2)
        {
            return None;
        }
        let feedback = self.feedback.lock().unwrap();
        // Quinn includes the prospective packet in its admission test.
        feedback
            .sender
            .datagram_window()
            .map(|limit| limit + u64::from(self.mtu))
    }

    fn max_stream_turn(&self) -> u8 {
        self.mode.stream_turn.load(Ordering::Relaxed)
    }

    fn metrics(&self) -> ControllerMetrics {
        if self.mode.get() == HANDSHAKE {
            return self.handshake.metrics();
        }
        let mut metrics = ControllerMetrics::default();
        if self.mode.get() == 0 {
            let feedback = self.feedback.lock().unwrap();
            metrics.congestion_window =
                feedback.sender.window().saturating_add(u64::from(self.mtu));
            let mut pace = (feedback.sender.pacing() / 8).max(65_536);
            if feedback.probe.as_ref().is_some_and(|p| p.pacing()) {
                pace = pace.max(startup::PROBE_BYTES_PER_SEC);
            }
            metrics.pacer_rate = Some(pace);
        } else {
            metrics.congestion_window = self.window();
            metrics.pacer_rate = Some(self.paced_rate());
        }
        metrics
    }

    fn clone_box(&self) -> Box<dyn Controller> {
        let mut feedback = self.feedback.lock().unwrap().clone();
        feedback.probe = None;
        feedback.sender.cancel_upload_start();
        #[cfg(feature = "datagram-probe")]
        feedback.sender.cancel_datagram_probe();
        Box::new(Self {
            mode: self.mode.clone(),
            handshake: self.handshake.clone_box(),
            feedback: Mutex::new(feedback),
            epoch: self.epoch,
            counts: self.counts,
            delivery: self.delivery,
            rtt: self.rtt,
            mtu: self.mtu,
        })
    }
    fn initial_window(&self) -> u64 {
        if self.mode.get() == HANDSHAKE {
            self.handshake.initial_window()
        } else {
            self.window()
        }
    }
    fn into_any(self: Box<Self>) -> Box<dyn Any> {
        self
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn feedback_controller(start: Instant) -> Box<Negotiated> {
        let mode = Arc::new(Rate::new(Default::default()));
        mode.set(0);
        mode.build(start, 1200)
            .into_any()
            .downcast::<Negotiated>()
            .ok()
            .unwrap()
    }

    #[cfg(feature = "datagram-probe")]
    #[test]
    fn only_a_dense_queue_of_small_datagrams_is_eligible() {
        let mut cc = feedback_controller(Instant::now());
        assert!(!cc.packed_burst(0, 0));
        assert!(!cc.packed_burst(15, 4800));
        assert!(!cc.packed_burst(16, 4799));
        assert!(cc.packed_burst(16, 4800));
        assert!(!cc.packed_burst(16, 4801));
        assert!(cc.packed_burst(32, 32 * 160));
        assert!(!cc.packed_burst(32, 32 * 1200));
        cc.on_mtu_update(1452);
        assert!(!cc.packed_burst(32, 32 * 160));
        assert!(cc.packed_burst(48, 48 * 160));
    }

    #[test]
    fn statistics_cannot_change_the_next_mtu_update() {
        let run = |observe| {
            let start = Instant::now();
            let mut cc = feedback_controller(start);
            let sent = start + Duration::from_millis(1);
            let ack = start + Duration::from_millis(2);
            let later = start + Duration::from_millis(3);
            cc.on_packet_sent(sent, 1200, 10, SpaceId::Data);
            cc.on_packet_sent(sent, 1452, 11, SpaceId::Data);
            cc.feedback
                .get_mut()
                .unwrap()
                .acked(Negotiated::nanos(start, ack), 10, 1200);
            cc.on_end_acks(ack, 1452, false, Some(10));
            cc.on_ack_frame_complete();
            // No intervening poll_transmit while a UDP transmit is buffered.
            if observe {
                let _ = cc.window();
            }
            // Quinn reports a successful MTU probe before the corresponding
            // packet acknowledgement reaches the congestion controller.
            cc.on_mtu_update(1452);
            cc.feedback
                .get_mut()
                .unwrap()
                .acked(Negotiated::nanos(start, later), 11, 1452);
            cc.on_end_acks(later, 0, false, Some(11));
            cc.on_ack_frame_complete();
            cc.window()
        };
        assert_eq!(run(false), run(true));
        assert_eq!(run(false), 32 * 1200 + 1200 + 1452 + 1452);
    }

    #[test]
    fn window_queries_do_not_split_ack_and_loss_feedback() {
        let start = Instant::now();
        let mut cc = feedback_controller(start);
        let sent = start + Duration::from_millis(1);
        let now = start + Duration::from_millis(2);
        let before = cc.window();
        cc.on_packet_sent(sent, 1200, 10, SpaceId::Data);
        cc.on_packet_sent(sent, 1200, 11, SpaceId::Data);
        cc.feedback
            .get_mut()
            .unwrap()
            .acked(Negotiated::nanos(start, now), 11, 1200);
        cc.on_end_acks(now, 1200, false, Some(11));
        assert_eq!(cc.window(), before);
        assert_eq!(cc.metrics().congestion_window, before);
        cc.on_packet_lost(now, 1200, 10, SpaceId::Data);
        cc.on_congestion_event(now, sent, false, 1200);
        cc.on_ack_frame_complete();
        assert_eq!(cc.window(), before + 1200);
    }

    #[test]
    fn stream_turns_require_compatible_standard_bbr() {
        use crate::BbrProfile::*;
        for profile in [Standard, Conservative, Aggressive] {
            let rate = Arc::new(Rate::new(profile));
            let controller = rate.clone().build(Instant::now(), 1200);
            assert!(!rate.select_stream_turns(true));
            assert_eq!(controller.max_stream_turn(), 1);
            rate.set(0);
            assert_eq!(controller.max_stream_turn(), 1);
            let enabled = cfg!(target_os = "linux") && profile == Standard;
            assert!(!rate.select_stream_turns(false));
            assert_eq!(controller.max_stream_turn(), 1);
            assert_eq!(rate.select_stream_turns(true), enabled);
            assert_eq!(controller.max_stream_turn(), if enabled { 12 } else { 1 });
            rate.set(125_000);
            assert!(!rate.select_stream_turns(true));
            assert_eq!(controller.max_stream_turn(), 1);
        }
    }

    #[test]
    fn pacing_is_independent_of_window_and_compensates_observed_packet_loss() {
        let rate = Arc::new(Rate::new(Default::default()));
        let start = Instant::now();
        let mut cc = rate
            .clone()
            .build(start, 1200)
            .into_any()
            .downcast::<Negotiated>()
            .ok()
            .unwrap();
        rate.set(bytes_per_second(4).unwrap());
        assert_eq!(cc.metrics().pacer_rate, Some(500_000));
        cc.rtt = Duration::from_millis(100);
        cc.slot(start).ack = 40;
        for pn in 0..20 {
            cc.on_packet_lost(start, 1200, pn, SpaceId::Data);
        }
        cc.on_end_acks(start, 0, false, Some(80));
        assert_eq!(cc.metrics().pacer_rate, Some(625_000));
        assert_eq!(cc.window(), 126_201);
        cc.on_end_acks(start + Duration::from_secs(8), 0, false, None);
        assert_eq!(cc.metrics().pacer_rate, Some(500_000));
    }

    #[test]
    fn upload_start_is_not_active_for_listeners_or_explicit_rates() {
        use crate::BbrProfile::{Conservative, Standard};
        assert!(!Rate::new(Standard).probe);
        assert!(!Rate::for_upload(Conservative, 0).probe);
        assert!(!Rate::for_upload(Standard, 1_000_000).probe);
        assert_eq!(
            Rate::for_upload(Standard, 0).probe,
            cfg!(any(target_os = "linux", windows))
        );
    }

    #[test]
    fn loss_ecn_or_path_change_cancels_the_sample() {
        let now = Instant::now();
        for event in 0..3 {
            let rate = Arc::new(Rate {
                probe: true,
                ..Rate::new(Default::default())
            });
            rate.set(0);
            let mut cc = rate
                .build(now, 1400)
                .into_any()
                .downcast::<Negotiated>()
                .ok()
                .unwrap();
            cc.rtt = Duration::from_millis(170);
            let initial = cc.window();
            cc.on_packet_sent(now, 1400, 0, SpaceId::Data);
            assert_eq!(cc.window(), initial);
            assert_eq!(cc.metrics().pacer_rate, Some(startup::PROBE_BYTES_PER_SEC));
            let clone = cc
                .clone_box()
                .into_any()
                .downcast::<Negotiated>()
                .ok()
                .unwrap();
            assert!(clone.feedback.lock().unwrap().probe.is_none());
            match event {
                0 => cc.on_packet_lost(now, 1400, 0, SpaceId::Data),
                1 => cc.on_congestion_event(now, now, false, 0),
                _ => cc.on_mtu_update(1420),
            }
            assert!(cc.feedback.get_mut().unwrap().probe.is_none());
        }
    }

    #[test]
    fn unconfirmed_upload_estimate_does_not_survive_congestion_or_migration() {
        let start = Instant::now();
        for event in 0..4 {
            let rate = Arc::new(Rate::new(Default::default()));
            rate.set(0);
            let mut cc = rate
                .build(start, 1400)
                .into_any()
                .downcast::<Negotiated>()
                .ok()
                .unwrap();
            let sender = &mut cc.feedback.get_mut().unwrap().sender;
            sender.rtt(170_000_000);
            sender.start_upload(64_000_000);
            assert_eq!(cc.window(), 1_360_000 + 1400);
            match event {
                0 => cc.on_congestion_event(start, start, false, 0),
                1 => cc.on_mtu_update(1420),
                2 => {
                    let cloned = cc.clone_box();
                    assert!(cloned.window() <= 65 * 1400);
                    assert_eq!(cc.window(), 1_360_000 + 1400);
                    continue;
                }
                _ => {
                    cc.on_packet_sent(start, 1400, 0, SpaceId::Data);
                    cc.on_packet_lost(start, 1400, 0, SpaceId::Data);
                }
            }
            assert!(cc.window() <= 65 * 1420);
            assert!(cc.metrics().pacer_rate.unwrap() < 1_000_000);
        }
    }
}
