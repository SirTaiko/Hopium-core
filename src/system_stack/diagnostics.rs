use super::packet::{DropReason, Segment};
use std::sync::Mutex;

/// Aggregate per-device counters, collected only with debug logging enabled.
#[derive(Default)]
pub(super) struct Diagnostics(Mutex<Counts>);
#[derive(Debug, Default)]
struct Counts {
    read: u64,
    max_ip_size: usize,
    oversize: u64,
    gso: u64,
    forward: u64,
    reverse: u64,
    injected: u64,
    malformed: u64,
    fragmented: u64,
    unsupported: u64,
    ip_checksum: u64,
    tcp_checksum: u64,
    missing_mapping: u64,
    ip_negative_zero: u64,
    tcp_negative_zero: u64,
}
impl Diagnostics {
    pub fn receive(&self, len: usize, mtu: Option<usize>) {
        if tracing::enabled!(tracing::Level::DEBUG) {
            let mut s = self.0.lock().unwrap();
            s.read += 1;
            s.max_ip_size = s.max_ip_size.max(len);
            match mtu {
                Some(limit) => s.oversize += u64::from(len > limit),
                None => s.gso += 1,
            }
        }
    }
    pub fn translated(&self, reverse: bool, segment: &Segment) {
        if tracing::enabled!(tracing::Level::DEBUG) {
            let mut s = self.0.lock().unwrap();
            s.ip_negative_zero += u64::from(segment.ip_negative_zero);
            s.tcp_negative_zero += u64::from(segment.tcp_negative_zero);
            if reverse {
                s.reverse += 1;
            } else {
                s.forward += 1;
            }
        }
    }
    pub fn sent(&self, count: usize) {
        if tracing::enabled!(tracing::Level::DEBUG) {
            self.0.lock().unwrap().injected += count as u64;
        }
    }
    pub fn drop_frame(&self, reason: DropReason) {
        if !tracing::enabled!(tracing::Level::DEBUG) {
            return;
        }
        let mut s = self.0.lock().unwrap();
        let count = match reason {
            DropReason::Malformed => &mut s.malformed,
            DropReason::Fragment => &mut s.fragmented,
            DropReason::Unsupported => &mut s.unsupported,
            DropReason::IpChecksum => &mut s.ip_checksum,
            DropReason::TcpChecksum => &mut s.tcp_checksum,
            DropReason::Mapping => &mut s.missing_mapping,
        };
        *count += 1;
    }
    pub fn report(&self) {
        if tracing::enabled!(tracing::Level::DEBUG) {
            tracing::debug!(counters=?*self.0.lock().unwrap(),"TUN system packet counters");
        }
    }
}
