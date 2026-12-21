use crate::{BbrProfile, bbr::Sender};

/// Quinn emits an ACK batch before detecting packets lost by that same ACK.
/// Apply it after loss detection even if the socket cannot send. Statistics
/// only read the committed model. Data packets before activation belong to the handshake.
#[derive(Clone)]
pub(crate) struct Feedback {
    pub(super) probe: Option<Box<super::startup::Probe>>,
    pub(crate) sender: Sender,
    first_number: Option<u64>,
    flight: u64,
    time: Option<u64>,
    end: Option<(u64, bool)>,
    acked: Vec<(u64, u16)>,
    lost: Vec<(u64, u16)>,
}

impl Feedback {
    pub fn new(profile: BbrProfile, mtu: u16) -> Self {
        Self {
            sender: Sender::new(profile, mtu),
            probe: None,
            first_number: None,
            flight: 0,
            time: None,
            end: None,
            acked: Vec::new(),
            lost: Vec::new(),
        }
    }
    pub fn sent(&mut self, now: u64, number: u64, size: u16) {
        self.finish();
        self.first_number.get_or_insert(number);
        self.sender.sent(now, self.flight, number, size);
        self.flight += u64::from(size);
    }
    pub fn acked(&mut self, now: u64, number: u64, size: u16) {
        if self.end.is_some() || self.time.is_some_and(|t| t != now) {
            self.finish();
        }
        if self.first_number.is_some_and(|first| number >= first) {
            self.time = Some(now);
            self.acked.push((number, size));
        }
    }
    pub fn end_acks(&mut self, now: u64, flight: u64, limited: bool) {
        if self.end.is_some() || self.time.is_some_and(|t| t != now) {
            self.finish();
        }
        self.time = Some(now);
        self.end = Some((flight, limited));
    }
    pub fn lost(&mut self, now: u64, number: u64, size: u16) {
        if self.time.is_some_and(|t| t != now) {
            self.finish();
        }
        if size != 0 && self.first_number.is_some_and(|first| number >= first) {
            self.time = Some(now);
            // Withdraw an unconfirmed upload estimate on the loss itself,
            // even for loss-only feedback with no subsequent ACK frame.
            self.sender.cancel_upload_start();
            self.lost.push((number, size));
        }
    }
    pub fn finish(&mut self) {
        let Some(now) = self.time.take() else { return };
        let acked_bytes: u64 = self.acked.iter().map(|(_, n)| u64::from(*n)).sum();
        let lost_bytes: u64 = self.lost.iter().map(|(_, n)| u64::from(*n)).sum();
        let (after_ack, limited) = self
            .end
            .take()
            .unwrap_or((self.flight.saturating_sub(acked_bytes), false));
        if !self.acked.is_empty() || !self.lost.is_empty() {
            self.acked.sort_unstable_by_key(|p| p.0);
            self.lost.sort_unstable_by_key(|p| p.0);
            self.sender.event(
                now,
                after_ack.saturating_add(acked_bytes),
                &self.acked,
                &self.lost,
            );
        }
        if let Some(probe) = self.probe.take_if(|p| p.complete())
            && self.lost.is_empty()
        {
            probe.apply(&mut self.sender);
        }
        self.flight = after_ack.saturating_sub(lost_bytes);
        if limited {
            self.sender.app_limited(self.flight);
        }
        self.acked.clear();
        self.lost.clear();
    }
}
