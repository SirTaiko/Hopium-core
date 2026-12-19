//! Optional, payload-free setup events shared with the embedding engine.
//! No address, destination, credentials, QUIC connection ID or raw error text.
use std::{
    future::Future,
    sync::{
        OnceLock,
        atomic::{AtomicU64, Ordering},
    },
    time::Instant,
};

pub fn span(side: &'static str) -> tracing::Span {
    static NEXT: AtomicU64 = AtomicU64::new(1);
    tracing::debug_span!("setup", side, id = NEXT.fetch_add(1, Ordering::Relaxed))
}

fn origin() -> Instant {
    static CLOCK: OnceLock<Instant> = OnceLock::new();
    *CLOCK.get_or_init(Instant::now)
}

pub fn expired(timer: &'static str) {
    tracing::debug!(
        timer,
        at_us = origin().elapsed().as_micros() as u64,
        "setup deadline"
    );
}

/// Guard deliberately reports cancellation when an outer deadline
/// drops an in-flight child without polling it to completion.
pub struct Phase {
    name: &'static str,
    start: Option<Instant>,
}

impl Phase {
    pub fn new(name: &'static str) -> Self {
        let start = tracing::enabled!(tracing::Level::DEBUG).then(|| {
            let _ = origin();
            Instant::now()
        });
        Self { name, start }
    }

    fn emit(&mut self, outcome: &'static str) {
        if let Some(start) = self.start.take() {
            let now = Instant::now();
            tracing::debug!(
                phase = self.name,
                outcome,
                at_us = now.duration_since(origin()).as_micros() as u64,
                elapsed_us = now.duration_since(start).as_micros() as u64,
                "setup phase"
            );
        }
    }

    pub fn finish(mut self, success: bool) {
        self.emit(if success { "ok" } else { "error" });
    }
}

impl Drop for Phase {
    fn drop(&mut self) {
        self.emit("cancelled");
    }
}

// Keep one copy of the child future. A nested async block here doubles
// the size of large, unoptimized HTTP/3 setup futures.
pub fn stage<T, E>(
    phase: &'static str,
    work: impl Future<Output = Result<T, E>>,
) -> impl Future<Output = Result<T, E>> {
    use futures_util::FutureExt;
    let timing = Phase::new(phase);
    work.map(move |result| {
        timing.finish(result.is_ok());
        result
    })
}
