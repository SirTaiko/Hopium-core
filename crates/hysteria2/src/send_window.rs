//! Only limit locally queued stream data. Flow control and CWND stay independent.
use futures_util::{FutureExt, future::BoxFuture};
use std::{future::Future, time::Duration};

// Allow about 1 MiB per ms of RTT (over 8 Gbit/s), shared across
// streams on the same connection. The base limit is monotonic. A blocked
// single uploader may temporarily wait for some of this credit to return.
// Stop tracking when fully expanded or on heavy multiplexing.
const MAX_TRACKED: usize = 16;
const MIB: u64 = 1024 * 1024;
const FULL: u64 = crate::CONNECTION_SEND_WINDOW;

fn path_budget(rtt: Duration) -> u64 {
    match rtt.as_millis() {
        0..=1 => 2 * MIB,
        2..=3 => 4 * MIB,
        4..=7 => 8 * MIB,
        _ => FULL,
    }
}

pub(super) struct Budget {
    limit: u64,
    writers: Vec<BoxFuture<'static, ()>>,
}

impl Budget {
    pub(super) fn new(adaptive: bool, rtt: Duration) -> Self {
        Self {
            limit: if adaptive { path_budget(rtt) } else { FULL },
            writers: Vec::new(),
        }
    }

    pub(super) fn compact(&self) -> bool {
        self.limit < FULL
    }

    pub(super) fn limit(&self) -> u64 {
        self.limit
    }

    #[cfg(any(windows, target_os = "linux", test))]
    fn refill_limit(&self) -> u64 {
        // Only a short, single upload may wait for a batch of ACKs.
        if self.limit <= 4 * MIB && self.writers.len() == 1 {
            self.limit - 256 * 1024
        } else {
            self.limit
        }
    }

    pub(super) fn writing(&self) -> bool {
        !self.writers.is_empty()
    }

    // stopped() waits for FIN and all stream data to be acknowledged or
    // for the peer to stop receiving. Never block a new stream on an ACK.
    pub(super) fn opened<F: Future + Send + 'static>(
        &mut self,
        rtt: Duration,
        stopped: F,
    ) -> Option<u64> {
        let changed = self.refresh(rtt);
        if !self.compact() {
            return changed;
        }
        if self.writers.len() == MAX_TRACKED {
            self.writers = Vec::new();
            self.limit = FULL;
            return Some(FULL);
        }
        self.writers.push(stopped.map(drop).boxed());
        changed
    }

    pub(super) fn refresh(&mut self, rtt: Duration) -> Option<u64> {
        let next = path_budget(rtt);
        let changed = next > self.limit;
        if changed {
            self.limit = next;
        }
        if self.compact() {
            self.writers
                .retain_mut(|f| f.as_mut().now_or_never().is_none());
        } else {
            self.writers = Vec::new();
        }
        changed.then_some(self.limit)
    }
}

// End both tasks when HTTP/3 closes. If the window has already grown,
// continue polling the same HTTP/3 driver for the rest of the session.
#[cfg(any(target_os = "linux", windows))]
pub(super) async fn drive(closed: impl Future, monitor: impl Future<Output = ()>) {
    tokio::pin!(closed);
    tokio::select! {
        _ = &mut closed => {}
        _ = monitor => { closed.await; }
    }
}

#[cfg(any(target_os = "linux", windows))]
mod upload {
    use super::Budget;
    use crate::CongestionControl;
    use quinn::{Connection, SendStream};
    use std::sync::atomic::{AtomicU8, Ordering};
    use std::{
        sync::{Arc, Mutex},
        time::Duration,
    };
    use tokio::sync::Notify;

    const DISABLED: u8 = 0;
    const WRITABLE: u8 = 1;
    const REFILLING: u8 = 2;

    pub(crate) struct Upload {
        conn: Connection,
        window: Mutex<Budget>,
        active: Notify,
        state: AtomicU8,
    }

    impl Upload {
        pub(crate) fn new(conn: &Connection, control: CongestionControl) -> Option<Arc<Self>> {
            let window = Budget::new(matches!(control, CongestionControl::Bbr(_)), conn.rtt());
            if !window.compact() {
                return None;
            }
            conn.set_send_window(window.limit());
            Some(Arc::new(Self {
                conn: conn.clone(),
                window: Mutex::new(window),
                active: Notify::new(),
                state: AtomicU8::new(DISABLED),
            }))
        }

        // A new stream and the periodic path check both restore the full
        // budget. Concurrent writers skip the lock on the write path.
        fn configure(&self, window: &Budget, changed: bool) {
            let state = if window.refill_limit() < window.limit() {
                WRITABLE
            } else {
                DISABLED
            };
            let old = self.state.swap(state, Ordering::Relaxed);
            if changed || old == REFILLING {
                self.conn.set_send_window(window.limit());
            }
        }

        pub(crate) fn writer_waiting(&self, waiting: bool) {
            let (before, after) = if waiting {
                (WRITABLE, REFILLING)
            } else {
                (REFILLING, WRITABLE)
            };
            if self.state.load(Ordering::Relaxed) != before {
                return;
            }
            // Only the fast check above runs outside the lock. A new
            // stream or an RTT increase could have intervened.
            let window = self.window.lock().unwrap();
            if self.state.load(Ordering::Relaxed) == before {
                self.state.store(after, Ordering::Relaxed);
                let limit = if waiting {
                    window.refill_limit()
                } else {
                    window.limit()
                };
                self.conn.set_send_window(limit);
            }
        }

        pub(crate) fn opened(&self, send: &SendStream) {
            let mut window = self.window.lock().unwrap();
            if !window.compact() {
                return;
            }
            let idle = !window.writing();
            let rtt = self.conn.rtt();
            let changed = window.opened(rtt, send.stopped()).is_some();
            self.configure(&window, changed);
            if idle {
                self.active.notify_one();
            }
        }

        // Driven by the existing HTTP/3 task. No periodic wakeups while idle.
        pub(crate) async fn monitor(&self) {
            loop {
                self.active.notified().await;
                loop {
                    tokio::time::sleep(Duration::from_secs(1)).await;
                    let mut window = self.window.lock().unwrap();
                    let rtt = self.conn.rtt();
                    let changed = window.refresh(rtt).is_some();
                    self.configure(&window, changed);
                    if !window.compact() {
                        return;
                    }
                    if !window.writing() {
                        break;
                    }
                }
            }
        }
    }
}

#[cfg(any(target_os = "linux", windows))]
pub(crate) use upload::Upload;

#[cfg(test)]
mod tests {
    use super::*;
    use std::future::{pending, ready};

    #[test]
    fn refill_batch_only_applies_to_one_short_adaptive_stream() {
        let short = Duration::from_micros(500);
        let mut budget = Budget::new(true, short);
        assert_eq!(budget.refill_limit(), 2 * MIB);
        budget.opened(short, std::future::pending::<()>());
        assert_eq!(budget.refill_limit(), 2 * MIB - 256 * 1024);
        assert_eq!(budget.limit(), 2 * MIB);
        budget.opened(short, std::future::pending::<()>());
        assert_eq!(budget.refill_limit(), 2 * MIB);
        budget.refresh(Duration::from_millis(170));
        assert_eq!(budget.refill_limit(), FULL);
        assert_eq!(Budget::new(false, short).refill_limit(), FULL);
    }

    #[test]
    fn only_adaptive_connections_start_with_a_path_budget() {
        assert_eq!(Budget::new(false, Duration::ZERO).limit(), FULL);
        for (us, mib) in [
            (0, 2),
            (1999, 2),
            (2000, 4),
            (3999, 4),
            (4000, 8),
            (7999, 8),
            (8000, 16),
            (170000, 16),
        ] {
            let b = Budget::new(true, Duration::from_micros(us));
            assert_eq!(b.limit(), mib * MIB);
            assert_eq!(b.compact(), mib < 16);
            assert!(!b.writing());
        }
    }

    #[tokio::test]
    async fn shared_budget_waits_for_all_acks_but_never_shrinks() {
        let local = Duration::from_micros(450);
        let mut budget = Budget::new(true, local);
        let (ack, done) = tokio::sync::oneshot::channel::<()>();
        assert_eq!(budget.opened(local, done), None);
        for _ in 0..8 {
            assert_eq!(budget.opened(local, ready(())), None);
        }
        assert_eq!(budget.limit(), 2 * MIB);
        assert!(budget.writing());
        assert_eq!(budget.refresh(Duration::from_millis(2)), Some(4 * MIB));
        assert_eq!(budget.refresh(local), None);
        assert!(budget.writing());
        ack.send(()).unwrap();
        assert_eq!(budget.refresh(local), None);
        assert!(!budget.writing());
        assert_eq!(budget.limit(), 4 * MIB);
        assert_eq!(
            budget.opened(Duration::from_millis(6), pending::<()>()),
            Some(8 * MIB)
        );
        assert_eq!(budget.refresh(Duration::from_millis(170)), Some(FULL));
        assert!(!budget.compact());
        assert!(!budget.writing());
        assert_eq!(budget.opened(local, pending::<()>()), None);
        assert!(!budget.writing());
    }

    #[test]
    fn parallel_streams_share_one_path_and_heavy_fanout_stops_tracking() {
        let local = Duration::from_micros(450);
        let mut budget = Budget::new(true, local);
        for _ in 0..MAX_TRACKED {
            assert_eq!(budget.opened(local, pending::<()>()), None);
        }
        assert_eq!(budget.limit(), 2 * MIB);
        assert_eq!(budget.opened(local, pending::<()>()), Some(FULL));
        assert!(!budget.writing());
        assert_eq!(budget.opened(local, pending::<()>()), None);
        assert!(!budget.compact());
    }

    #[test]
    fn an_active_stream_recovers_the_full_window_when_rtt_increases() {
        let local = Duration::from_micros(500);
        let mut w = Budget::new(true, local);
        assert_eq!(w.opened(local, pending::<()>()), None);
        assert_eq!(w.refresh(Duration::from_millis(170)), Some(FULL));
        assert!(!w.writing());
        assert_eq!(w.refresh(local), None);
        assert!(!w.compact());
    }

    #[cfg(any(target_os = "linux", windows))]
    #[tokio::test]
    async fn http3_lifetime_is_independent_of_the_monitor() {
        assert!(drive(ready(()), pending()).now_or_never().is_some());
        let (close, idle) = tokio::sync::oneshot::channel::<()>();
        let task = drive(idle, ready(()));
        tokio::pin!(task);
        assert!(task.as_mut().now_or_never().is_none());
        close.send(()).unwrap();
        assert!(task.as_mut().now_or_never().is_some());
    }

    #[tokio::test]
    async fn sequential_streams_can_reuse_a_budget_after_ack() {
        let local = Duration::from_micros(1999);
        let mut w = Budget::new(true, local);
        let (ack, done) = tokio::sync::oneshot::channel::<()>();
        assert_eq!(w.opened(local, done), None);
        assert_eq!(w.refresh(local), None);
        ack.send(()).unwrap();
        assert_eq!(w.opened(local, ready(())), None);
        assert!(w.compact());
        assert_eq!(
            w.opened(Duration::from_millis(8), pending::<()>()),
            Some(FULL)
        );
        assert!(!w.compact());
    }
}
