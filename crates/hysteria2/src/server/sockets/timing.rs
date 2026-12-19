//! Fixed-size handoff counters. Only debug runs wrap the I/O waker.
use futures_util::task::{ArcWake, AtomicWaker};
use std::{
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    task::{Context, Poll},
    time::Instant,
};

#[derive(Debug)]
pub(super) struct Batch {
    pub data: super::Prepared,
    pub sample: Option<(Instant, Instant)>,
    pub depth: usize,
}

#[derive(Default, Debug)]
pub(super) struct Totals {
    batches: u64,
    high: usize,
    full: u64,
    samples: u64,
    us: u64,
    peak: u64,
    handoff: [u64; 32],
    queued: [u64; 32],
}

fn bucket(us: u64) -> usize {
    (u64::BITS - us.leading_zeros()).min(31) as usize
}

fn percentile(hist: &[u64; 32], n: u64, rank: u64) -> u64 {
    let mut total = 0;
    for (i, &count) in hist.iter().enumerate() {
        total += count;
        if total * 100 >= n * rank {
            return (1u64 << i) - 1;
        }
    }
    0
}

impl Totals {
    pub fn record(&mut self, batch: &Batch, capacity: usize) {
        self.batches += 1;
        self.high = self.high.max(batch.depth);
        self.full += u64::from(batch.depth == capacity);
        if let Some((read, sent)) = batch.sample {
            let now = Instant::now();
            let elapsed = now.duration_since(read).as_micros() as u64;
            let queued = now.duration_since(sent).as_micros() as u64;
            self.samples += 1;
            self.us += elapsed;
            self.peak = self.peak.max(elapsed);
            self.handoff[bucket(elapsed)] += 1;
            self.queued[bucket(queued)] += 1;
            if elapsed >= 1000 || self.samples.is_multiple_of(32) {
                tracing::debug!(
                    elapsed_us = elapsed,
                    queued_us = queued,
                    depth = batch.depth,
                    "UDP handoff"
                );
            }
        }
    }
}

impl Drop for Totals {
    fn drop(&mut self) {
        // Percentiles are the inclusive upper edges of log2 buckets.
        tracing::info!(
            batches = self.batches,
            queue_high = self.high,
            full_batches = self.full,
            samples = self.samples,
            handoff_mean_us = self.us.checked_div(self.samples).unwrap_or(0),
            handoff_p50_le_us = percentile(&self.handoff, self.samples, 50),
            handoff_p95_le_us = percentile(&self.handoff, self.samples, 95),
            handoff_p99_le_us = percentile(&self.handoff, self.samples, 99),
            handoff_max_us = self.peak,
            queued_p99_le_us = percentile(&self.queued, self.samples, 99),
            "UDP intake totals"
        );
    }
}

/// A wake means readiness was delivered by Tokio, not when the packet
/// reached the NIC. Keep the first wake if the reactor coalesces events.
pub(super) struct Wake {
    start: Instant,
    at: AtomicU64,
    parent: AtomicWaker,
}

impl Wake {
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            start: Instant::now(),
            at: AtomicU64::new(0),
            parent: AtomicWaker::new(),
        })
    }
    fn now(&self) -> u64 {
        1 + self.start.elapsed().as_micros() as u64
    }
    pub fn poll<T>(
        self: &Arc<Self>,
        cx: &mut Context<'_>,
        pending: &mut Option<u64>,
        read: impl FnOnce(&mut Context<'_>) -> Poll<T>,
    ) -> Poll<T> {
        self.parent.register(cx.waker());
        let woke = self.at.swap(0, Ordering::Acquire);
        let now = self.now();
        if let Some(parked) = pending.take()
            && woke != 0
        {
            let ready_us = woke.saturating_sub(parked);
            let dispatch_us = now.saturating_sub(woke);
            if dispatch_us >= 1000 || ready_us >= 10000 {
                tracing::debug!(ready_us, dispatch_us, "UDP reader wake");
            }
        }
        let waker = futures_util::task::waker_ref(self);
        let result = read(&mut Context::from_waker(&waker));
        if result.is_pending() {
            *pending = Some(now);
        }
        result
    }
}

impl ArcWake for Wake {
    fn wake_by_ref(this: &Arc<Self>) {
        let _ = this
            .at
            .compare_exchange(0, this.now(), Ordering::Release, Ordering::Relaxed);
        this.parent.wake();
    }
}

#[test]
fn histogram_edges_include_the_ranked_handoff() {
    let mut bins = [0u64; 32];
    for delay in 0..100 {
        bins[bucket(delay)] += 1;
    }
    assert_eq!(percentile(&bins, 100, 1), 0);
    assert_eq!(percentile(&bins, 100, 50), 63);
    assert_eq!(percentile(&bins, 100, 99), 127);
    assert_eq!(percentile(&[0; 32], 0, 99), 0);
}
