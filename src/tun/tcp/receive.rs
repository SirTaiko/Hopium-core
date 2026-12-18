//! Sequence arithmetic is relative to RCV.NXT. The advertised window is much
//! smaller than half the sequence space, even with window scaling enabled.
use super::{
    stream::Buffers,
    wire::{FIN, Segment},
};
use std::{io, ops::Range};

const MAX_RANGES: usize = 32;

pub(super) struct Receive {
    pub next: u32,
    scale: u8,
    /// Window promised by the most recent ACK, less bytes already accepted.
    window: usize,
    /// Non-overlapping ranges ahead of next. Data and holes share rx with
    /// the in-order prefix, so one packet can fill a hole without moving data.
    ranges: Vec<Range<usize>>,
    fin: Option<usize>,
    draining: bool,
}

impl Receive {
    pub fn new(next: u32, scale: u8) -> Self {
        Self {
            next,
            scale,
            window: 65535,
            ranges: Vec::new(),
            fin: None,
            draining: false,
        }
    }

    pub fn acceptable(&self, s: &Segment<'_>) -> bool {
        let start = s.seq.wrapping_sub(self.next) as i32;
        let inside = |offset: i32| offset >= 0 && (offset as usize) < self.window;
        if s.len() == 0 {
            inside(start) || (start == 0 && self.window == 0)
        } else {
            inside(start) || inside(start.wrapping_add(s.len() as i32 - 1))
        }
    }

    fn available(&self, b: &Buffers) -> usize {
        if self.draining && b.readable != 0 {
            return 0;
        }
        (b.rx_limit - b.readable).min(65535usize << self.scale)
    }

    pub fn update_due(&self, b: &Buffers) -> bool {
        !b.eof && self.available(b).saturating_sub(self.window) >= self.threshold(b)
    }
    fn threshold(&self, b: &Buffers) -> usize {
        // Re-open small windows promptly. With ample space an ordinary ACK
        // will advertise the freed bytes without a second wakeup.
        if self.window <= 4096 {
            1460.min(b.rx_limit / 2)
        } else {
            (b.rx_limit / 4).min(32768)
        }
    }
    pub fn advertise(&mut self, b: &mut Buffers) -> u16 {
        self.draining &= b.readable != 0;
        let win = self.available(b) >> self.scale;
        self.window = win << self.scale;
        b.notify_at = if b.eof {
            None
        } else if self.draining {
            Some(0)
        } else {
            b.rx_limit.checked_sub(self.window + self.threshold(b))
        };
        win as u16
    }

    fn defer(&mut self, b: &Buffers) {
        // Do not advance RCV.NXT over the rejected segment. A nonempty
        // prefix will wake the stack once handed to QUIC. With no prefix
        // there is no such wake, so allow a normal TCP retransmission.
        if b.readable != 0 {
            self.draining = true;
            self.window = 0;
        }
    }

    pub fn accept(&mut self, b: &mut Buffers, s: &Segment<'_>) -> io::Result<()> {
        if b.eof {
            return Ok(());
        }
        let start = i64::from(s.seq.wrapping_sub(self.next) as i32);
        let last = start + s.data.len() as i64;
        if s.has(FIN) && last >= 0 && (last as usize) < self.window && self.fin.is_none() {
            self.fin = Some(last as usize);
        }
        let left = start.max(0) as usize;
        let right = (last.max(0) as usize)
            .min(self.fin.unwrap_or(self.window))
            .min(self.window);
        let mut added = 0;
        if left < right {
            let from = (left as i64 - start) as usize;
            let data = &s.data[from..from + (right - left)];
            if left == 0 && self.ranges.is_empty() {
                if !b.append_rx(data)? {
                    self.defer(b);
                    return Ok(());
                }
                added = data.len();
            } else {
                added = self.insert(b, left..right, data)?;
            }
        }
        if added != 0 {
            let new = self.fin.map_or(added, |end| added.min(end));
            b.readable += new;
            // A previously accepted out-of-order tail may extend a few
            // bytes past a later, scale-rounded window edge.
            self.window = self.window.saturating_sub(new);
            self.next = self.next.wrapping_add(new as u32);
            self.fin = self.fin.map(|offset| offset - new);
            b.wake_reader();
        }
        if self.fin == Some(0) {
            // FIN consumes one sequence number. Ignore all data after the FIN.
            self.next = self.next.wrapping_add(1);
            self.window = self.window.saturating_sub(1);
            self.ranges.clear();
            self.fin = None;
            b.rx.truncate(b.ring_prefix());
            b.eof = true;
            b.wake_reader();
        }
        Ok(())
    }

    fn insert(&mut self, b: &mut Buffers, span: Range<usize>, data: &[u8]) -> io::Result<usize> {
        let first = self.ranges.partition_point(|r| r.end < span.start);
        let last = self.ranges.partition_point(|r| r.start <= span.end);
        if first == last && self.ranges.len() == MAX_RANGES && span.start != 0 {
            return Ok(0); // Keep the gap open. The peer must retransmit.
        }
        let prefix = b.ring_prefix();
        if !b.reserve_rx(prefix + span.end)? {
            self.defer(b);
            return Ok(0);
        }
        let mut merged = span.clone();
        let mut cursor = span.start;
        // First arrival wins, even for partially overlapping retransmissions.
        for prev in &self.ranges[first..last] {
            merged.start = merged.start.min(prev.start);
            merged.end = merged.end.max(prev.end);
            if cursor < prev.start {
                b.rx.write_at(
                    prefix + cursor,
                    &data[cursor - span.start..prev.start - span.start],
                );
            }
            cursor = cursor.max(prev.end);
        }
        if cursor < span.end {
            b.rx.write_at(prefix + cursor, &data[cursor - span.start..]);
        }
        if merged.start != 0 {
            self.ranges.splice(first..last, [merged]);
            return Ok(0);
        }
        self.ranges.drain(..last);
        for r in &mut self.ranges {
            r.start -= merged.end;
            r.end -= merged.end;
        }
        Ok(merged.end)
    }
}
