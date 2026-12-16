//! Send-side sequence space. The front of the relay queue corresponds to
//! SND.UNA. Bytes are discarded only after a cumulative acknowledgment.
use super::{
    stream::Buffers,
    wire::{ACK, FIN, PSH, Segment},
};
use std::time::{Duration, Instant};

const MIN_RTO: Duration = Duration::from_millis(200);
const MAX_RTO: Duration = Duration::from_secs(60);
const RETRIES: u8 = 9;

pub(super) fn before(a: u32, b: u32) -> bool {
    (a.wrapping_sub(b) as i32) < 0
}

#[derive(Default)]
struct Rtt {
    smooth: Duration,
    variance: Duration,
    sample: Option<(u32, Instant)>,
}
impl Rtt {
    fn ack(&mut self, ack: u32, now: Instant) {
        let Some((end, t)) = self.sample else {
            return;
        };
        if before(ack, end) {
            return;
        }
        self.sample = None;
        let delta = now.duration_since(t).max(Duration::from_micros(1));
        if self.smooth.is_zero() {
            self.smooth = delta;
            self.variance = delta / 2;
        } else {
            self.variance = (self.variance * 3 + self.smooth.abs_diff(delta)) / 4;
            self.smooth = (self.smooth * 7 + delta) / 8;
        }
    }
    fn timeout(&self) -> Duration {
        if self.smooth.is_zero() {
            return Duration::from_secs(1);
        }
        (self.smooth + (4 * self.variance).max(Duration::from_millis(1))).clamp(MIN_RTO, MAX_RTO)
    }
}

pub(super) struct Send {
    pub next: u32,
    una: u32,
    scale: u8,
    window: usize,
    window_seq: u32,
    window_ack: u32,
    pub mss: usize,
    cwnd: usize,
    threshold: usize,
    avoidance: usize,
    duplicates: u8,
    recover: Option<u32>,
    // First unconfirmed byte that still needs to be sent with the new
    // segment size, or under the reduced congestion window after a timeout.
    replay: Option<u32>,
    retry: bool,
    probe: bool,
    rtt: Rtt,
    backoff: u8,
    pub timer: Option<Instant>,
    fin_sent: bool,
    pub finished: bool,
}
pub(super) struct Plan {
    pub seq: u32,
    pub offset: usize,
    pub n: usize,
    pub flags: u8,
    /// Only a new transmission counts as local progress for the idle timer.
    pub progress: bool,
}
impl Send {
    pub fn new(next: u32, ack: &Segment<'_>, scale: u8, mss: usize) -> Self {
        Self {
            next,
            una: next,
            scale,
            window: usize::from(ack.window) << scale,
            window_seq: ack.seq,
            window_ack: ack.ack,
            mss,
            cwnd: (10 * mss).min((2 * mss).max(14600)),
            threshold: usize::MAX,
            avoidance: 0,
            duplicates: 0,
            recover: None,
            replay: None,
            retry: false,
            probe: false,
            rtt: Rtt::default(),
            backoff: 0,
            timer: None,
            fin_sent: false,
            finished: false,
        }
    }
    fn flight(&self) -> usize {
        self.next.wrapping_sub(self.una) as usize
    }
    pub fn contains(&self, seq: u32) -> bool {
        (seq.wrapping_sub(self.una) as usize) < self.flight()
    }
    pub fn restart_flight(&mut self) {
        if self.flight() != 0 {
            self.retry = false;
            self.recover = None;
            self.replay = Some(self.una);
            self.rtt.sample = None;
            self.timer = None;
        }
    }

    fn repacketize(&mut self) {
        if self.flight() != 0 {
            self.retry = true;
            self.rtt.sample = None;
        }
    }

    /// False means the peer acknowledged unsent sequence space. Ignore the
    /// entire segment and reply with our current ACK in that case.
    pub fn ack(&mut self, b: &mut Buffers, s: &Segment<'_>, now: Instant) -> bool {
        if before(self.next, s.ack) {
            return false;
        }
        if before(s.ack, self.una) {
            return true;
        }
        let old_window = self.window;
        if before(self.window_seq, s.seq)
            || self.window_seq == s.seq && !before(s.ack, self.window_ack)
        {
            self.window_seq = s.seq;
            self.window_ack = s.ack;
            self.window = usize::from(s.window) << self.scale;
        }
        let advance = s.ack.wrapping_sub(self.una) as usize;
        if self.window != 0 && old_window == 0 {
            self.probe = false;
            self.backoff = 0;
            self.timer = None;
            self.repacketize();
        }
        if advance == 0 {
            if old_window == self.window && self.window > 0 && self.flight() > 0 && s.len() == 0 {
                self.duplicates = self.duplicates.saturating_add(1);
                if self.duplicates == 3 && self.recover.is_none() && self.replay.is_none() {
                    self.threshold = (self.flight() / 2).max(2 * self.mss);
                    self.cwnd = self.threshold + 3 * self.mss;
                    self.recover = Some(self.next);
                    self.repacketize();
                } else if self.duplicates > 3 && self.recover.is_some() {
                    self.cwnd = (self.cwnd + self.mss).min(b.tx_limit);
                }
            } else {
                self.duplicates = 0;
            }
            return true;
        }

        self.una = s.ack;
        if let Some(cursor) = self.replay {
            if self.next == self.una {
                self.replay = None;
            } else if before(cursor, self.una) {
                self.replay = Some(self.una);
            }
        }
        self.duplicates = 0;
        self.backoff = 0;
        self.retry = false;
        self.probe = false;
        self.rtt.ack(s.ack, now);
        self.timer = (self.flight() != 0).then(|| now + self.rtt.timeout());
        let bytes = b.tx.len().min(advance);
        if bytes != 0 {
            b.tx.discard(bytes);
            b.wake_writer();
        }
        if advance > bytes {
            debug_assert!(self.fin_sent && advance == bytes + 1);
            self.finished = true;
            b.tx.release();
        }
        if let Some(recover) = self.recover {
            if before(s.ack, recover) {
                // A partial ACK during recovery identifies the next hole.
                self.cwnd = self.threshold + self.mss;
                self.repacketize();
            } else {
                self.cwnd = self.threshold;
                self.recover = None;
            }
        } else if self.cwnd < self.threshold {
            self.cwnd = (self.cwnd + bytes.min(self.mss)).min(b.tx_limit);
        } else {
            self.avoidance += bytes;
            if self.avoidance >= self.cwnd {
                self.avoidance -= self.cwnd;
                self.cwnd = (self.cwnd + self.mss).min(b.tx_limit);
            }
        }
        true
    }

    fn queued(&self, b: &Buffers) -> bool {
        !self.fin_sent && (self.flight() < b.tx.len() || b.shutdown)
    }
    pub fn ready(&self, b: &Buffers) -> bool {
        let allowed = self.window.min(self.cwnd);
        self.retry
            || self.probe
            || match self.replay {
                Some(cursor) => (cursor.wrapping_sub(self.una) as usize) < allowed,
                None => self.queued(b) && self.flight() < allowed,
            }
    }
    fn timer_interval(&self) -> Duration {
        (self.rtt.timeout() * (1u32 << self.backoff.min(10))).min(MAX_RTO)
    }
    pub fn arm(&mut self, b: &Buffers, now: Instant) {
        if self.flight() != 0 || self.window == 0 && self.queued(b) {
            if self.timer.is_none() {
                self.timer = Some(now + self.timer_interval());
            }
        } else {
            self.timer = None;
        }
    }
    pub fn expire(&mut self, now: Instant) -> bool {
        if self.timer.is_none_or(|t| t > now) {
            return true;
        }
        self.timer = None;
        self.rtt.sample = None;
        self.duplicates = 0;
        self.backoff = self.backoff.saturating_add(1);
        if self.window == 0 {
            self.probe = true;
            return true;
        }
        if self.backoff > RETRIES {
            return false;
        }
        if self.backoff == 1 {
            self.threshold = (self.flight() / 2).max(2 * self.mss);
        }
        self.recover = None;
        self.avoidance = 0;
        self.cwnd = self.mss;
        self.restart_flight();
        true
    }

    pub fn plan(&mut self, b: &Buffers, mss: usize, batch: usize, now: Instant) -> Option<Plan> {
        if !self.ready(b) {
            return None;
        }
        let retransmit = std::mem::take(&mut self.retry);
        let probe = std::mem::take(&mut self.probe);
        let flight = self.flight();
        let replay = if retransmit || probe {
            None
        } else {
            self.replay
        };
        let sending = !(retransmit || probe && flight != 0 || replay.is_some());
        let offset = if sending {
            flight
        } else {
            replay.unwrap_or(self.una).wrapping_sub(self.una) as usize
        };
        let space = if probe || self.window == 0 {
            1
        } else if retransmit {
            flight.min(mss).min(self.window)
        } else if replay.is_some() {
            (self.window.min(self.cwnd).min(flight) - offset).min(batch)
        } else {
            (self.window.min(self.cwnd) - flight).min(batch)
        };
        let available = b.tx.len().saturating_sub(offset);
        let n = available.min(space);
        let fin = b.shutdown
            && n == available
            && n < space
            && self.window > 0
            && (sending || self.fin_sent && n < flight);
        if n == 0 && !fin {
            // Window closed while only a FIN is waiting. A keepalive-style ACK
            // elicits a current window without advancing sequence space.
            return Some(Plan {
                seq: self.una.wrapping_sub(1),
                offset: 0,
                n: 0,
                flags: ACK,
                progress: false,
            });
        }
        let mut flags = ACK;
        if fin {
            flags |= FIN;
            self.fin_sent = true;
        }
        if n != 0 && n == available {
            flags |= PSH;
        }
        let seq = self.una.wrapping_add(offset as u32);
        if replay.is_some() {
            let cursor = seq.wrapping_add(n as u32 + u32::from(fin));
            self.replay = (cursor != self.next).then_some(cursor);
        }
        if sending {
            self.next = self.next.wrapping_add(n as u32 + u32::from(fin));
            if !probe && self.backoff == 0 && self.recover.is_none() && self.rtt.sample.is_none() {
                self.rtt.sample = Some((self.next, now));
            }
        }
        Some(Plan {
            seq,
            offset,
            n,
            flags,
            progress: sending && !probe,
        })
    }
}
