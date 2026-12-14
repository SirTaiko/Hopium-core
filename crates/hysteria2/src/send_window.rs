//! Only limit locally queued stream data. Flow control and CWND stay independent.
use futures_util::{FutureExt, future::BoxFuture};
use std::{future::Future, time::Duration};

// 2 MiB covers over 8 Gbit/s at 2 ms. Use the full budget on slower paths.
const SHORT_RTT: Duration = Duration::from_millis(2);
pub(super) const SINGLE_STREAM_WINDOW: u64 = 2 * 1024 * 1024;

// Avoid keeping 16 MiB of retransmission data for a few parallel LAN
// transfers. As for a single stream, allow roughly 1 MiB per ms of RTT.
// Tracking stops on migration to a slower path or on heavy multiplexing.
const SHARED_WINDOW: u64 = 8 * 1024 * 1024;
const SHARED_RTT: Duration = Duration::from_millis(8);
const MAX_TRACKED: usize = 16;

pub(super) enum SendWindow {
    Full,
    Single(Option<BoxFuture<'static, ()>>),
    Shared(Vec<BoxFuture<'static, ()>>),
}

impl SendWindow {
    pub(super) fn new(adaptive: bool, rtt: Duration) -> Self {
        if adaptive && rtt < SHORT_RTT {
            Self::Single(None)
        } else {
            Self::Full
        }
    }

    pub(super) fn compact(&self) -> bool {
        !matches!(self, Self::Full)
    }

    pub(super) fn writing(&self) -> bool {
        match self {
            Self::Single(first) => first.is_some(),
            Self::Shared(writers) => !writers.is_empty(),
            Self::Full => false,
        }
    }

    pub(super) fn limit(&self) -> u64 {
        match self {
            Self::Single(_) => SINGLE_STREAM_WINDOW,
            Self::Shared(_) => SHARED_WINDOW,
            Self::Full => crate::CONNECTION_SEND_WINDOW,
        }
    }

    // stopped() waits for FIN and all stream data to be acknowledged or
    // for the peer to stop receiving. Never block a new stream on an ACK.
    // Return true only if the caller needs to increase the connection limit.
    pub(super) fn opened<F: Future + Send + 'static>(&mut self, rtt: Duration, stopped: F) -> bool {
        if self.refresh(rtt) {
            return true;
        }
        let stopped = stopped.map(drop);
        match self {
            Self::Full => false,
            Self::Single(first) => {
                if let Some(previous) = first.take() {
                    *self = Self::Shared(vec![previous, stopped.boxed()]);
                    true
                } else {
                    *first = Some(stopped.boxed());
                    false
                }
            }
            Self::Shared(writers) if writers.len() < MAX_TRACKED => {
                writers.push(stopped.boxed());
                false
            }
            Self::Shared(_) => {
                *self = Self::Full;
                true
            }
        }
    }

    pub(super) fn refresh(&mut self, rtt: Duration) -> bool {
        match self {
            Self::Full => return false,
            Self::Single(first) if rtt < SHORT_RTT => {
                if first
                    .as_mut()
                    .is_some_and(|f| f.as_mut().now_or_never().is_some())
                {
                    *first = None;
                }
                return false;
            }
            Self::Shared(writers) if rtt < SHARED_RTT => {
                // Remove completed senders without shrinking the connection
                // window. The monitor can sleep when no writers remain.
                writers.retain_mut(|f| f.as_mut().now_or_never().is_none());
                return false;
            }
            _ => {}
        }
        *self = Self::Full;
        true
    }
}

// End both tasks when HTTP/3 closes. If the window has already grown,
// continue polling the same HTTP/3 driver for the rest of the session.
#[cfg(target_os = "linux")]
pub(super) async fn drive(closed: impl Future, monitor: impl Future<Output = ()>) {
    tokio::pin!(closed);
    tokio::select! {
        _ = &mut closed => {}
        _ = monitor => { closed.await; }
    }
}

#[cfg(target_os = "linux")]
mod upload {
    use super::{SHORT_RTT, SINGLE_STREAM_WINDOW, SendWindow};
    use crate::CongestionControl;
    use quinn::{Connection, SendStream};
    use std::{
        sync::{Arc, Mutex},
        time::Duration,
    };
    use tokio::sync::Notify;

    // All senders use the same path. Keep a single small send budget
    // until the RTT or number of streams warrants more. Never shrink
    // credit already granted to live writers.
    struct Budget {
        senders: SendWindow,
        current: u64,
    }
    impl Budget {
        fn grow(&mut self, rtt: Duration) -> Option<u64> {
            let next = if self.senders.compact() && rtt < SHORT_RTT {
                SINGLE_STREAM_WINDOW
            } else {
                self.senders.limit()
            };
            if next <= self.current {
                return None;
            }
            self.current = next;
            Some(next)
        }
    }

    pub(crate) struct Upload {
        conn: Connection,
        window: Mutex<Budget>,
        active: Notify,
    }

    impl Upload {
        pub(crate) fn new(conn: &Connection, control: CongestionControl) -> Option<Arc<Self>> {
            let window = SendWindow::new(matches!(control, CongestionControl::Bbr(_)), conn.rtt());
            if !window.compact() {
                return None;
            }
            conn.set_send_window(SINGLE_STREAM_WINDOW);
            Some(Arc::new(Self {
                conn: conn.clone(),
                window: Mutex::new(Budget {
                    senders: window,
                    current: SINGLE_STREAM_WINDOW,
                }),
                active: Notify::new(),
            }))
        }

        pub(crate) fn opened(&self, send: &SendStream) {
            let mut window = self.window.lock().unwrap();
            if !window.senders.compact() {
                return;
            }
            let idle = !window.senders.writing();
            let rtt = self.conn.rtt();
            window.senders.opened(rtt, send.stopped());
            if let Some(limit) = window.grow(rtt) {
                self.conn.set_send_window(limit);
            }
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
                    window.senders.refresh(rtt);
                    if let Some(limit) = window.grow(rtt) {
                        self.conn.set_send_window(limit);
                    }
                    if !window.senders.compact() {
                        return;
                    }
                    if !window.senders.writing() {
                        break;
                    }
                }
            }
        }
    }

    #[cfg(test)]
    #[test]
    fn short_uploads_share_credit_until_rtt_or_concurrency_requires_more() {
        use std::future::pending;
        let short = Duration::from_micros(500);
        let mut budget = Budget {
            senders: SendWindow::new(true, short),
            current: SINGLE_STREAM_WINDOW,
        };
        for _ in 0..8 {
            budget.senders.opened(short, pending::<()>());
            assert_eq!(budget.grow(short), None);
        }
        assert!(budget.senders.writing());
        budget.senders.refresh(SHORT_RTT);
        assert_eq!(budget.grow(SHORT_RTT), Some(super::SHARED_WINDOW));
        assert_eq!(budget.grow(short), None);
        budget.senders.refresh(super::SHARED_RTT);
        assert_eq!(
            budget.grow(super::SHARED_RTT),
            Some(crate::CONNECTION_SEND_WINDOW)
        );
        assert_eq!(budget.grow(short), None);
        let mut busy = Budget {
            senders: SendWindow::new(true, short),
            current: SINGLE_STREAM_WINDOW,
        };
        for _ in 0..=super::MAX_TRACKED {
            busy.senders.opened(short, pending::<()>());
        }
        assert_eq!(busy.grow(short), Some(crate::CONNECTION_SEND_WINDOW));
    }
}

#[cfg(target_os = "linux")]
pub(crate) use upload::Upload;

#[cfg(test)]
mod tests {
    use super::*;
    use std::future::{pending, ready};

    #[test]
    fn low_latency_senders_increase_the_budget_only_on_overlap() {
        let local = Duration::from_micros(400);
        assert!(!SendWindow::new(false, local).compact());
        assert!(!SendWindow::new(true, SHORT_RTT).compact());
        let mut sequential = SendWindow::new(true, local);
        assert!(sequential.compact());
        assert!(!sequential.opened(local, ready(())));
        assert!(!sequential.opened(local, ready(())));
        assert!(!sequential.refresh(local));
        assert!(!sequential.writing());
        assert!(sequential.compact());

        let mut parallel = SendWindow::new(true, local);
        assert!(!parallel.opened(local, pending::<()>()));
        assert!(!parallel.refresh(local));
        assert!(parallel.writing());
        assert!(parallel.opened(local, pending::<()>()));
        assert_eq!(parallel.limit(), SHARED_WINDOW);
        assert!(parallel.writing());
        assert!(!parallel.opened(local, pending::<()>()));
        assert!(parallel.compact());
    }

    #[tokio::test]
    async fn shared_budget_waits_for_all_acks_but_never_shrinks() {
        let local = Duration::from_micros(450);
        let mut budget = SendWindow::new(true, local);
        let (ack, done) = tokio::sync::oneshot::channel::<()>();
        assert!(!budget.opened(local, done));
        assert_eq!(budget.limit(), SINGLE_STREAM_WINDOW);
        assert!(budget.opened(local, ready(())));
        assert_eq!(budget.limit(), SHARED_WINDOW);
        assert!(!budget.refresh(local));
        assert!(budget.writing());
        ack.send(()).unwrap();
        assert!(!budget.refresh(local));
        assert!(!budget.writing());
        assert_eq!(budget.limit(), SHARED_WINDOW);
        assert!(!budget.opened(local, pending::<()>()));
        assert!(budget.refresh(SHARED_RTT));
        assert_eq!(budget.limit(), crate::CONNECTION_SEND_WINDOW);
        assert!(!budget.writing());
        assert!(!budget.compact());
    }

    #[test]
    fn large_fanout_stops_tracking_writers() {
        let local = Duration::from_micros(450);
        let mut budget = SendWindow::new(true, local);
        for i in 0..MAX_TRACKED {
            assert_eq!(budget.opened(local, pending::<()>()), i == 1);
        }
        assert_eq!(budget.limit(), SHARED_WINDOW);
        assert!(budget.opened(local, pending::<()>()));
        assert_eq!(budget.limit(), crate::CONNECTION_SEND_WINDOW);
        assert!(!budget.writing());
        assert!(!budget.opened(local, pending::<()>()));
        assert!(!budget.compact());
    }

    #[test]
    fn an_active_stream_recovers_the_full_window_when_rtt_increases() {
        let local = Duration::from_micros(500);
        let mut w = SendWindow::new(true, local);
        assert!(!w.opened(local, pending::<()>()));
        assert!(w.refresh(Duration::from_millis(170)));
        assert!(!w.writing());
        assert!(!w.refresh(local));
        assert!(!w.compact());
    }

    #[cfg(target_os = "linux")]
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
        let local = SHORT_RTT - Duration::from_nanos(1);
        let mut w = SendWindow::new(true, local);
        let (ack, done) = tokio::sync::oneshot::channel::<()>();
        assert!(!w.opened(local, done));
        assert!(!w.refresh(local));
        ack.send(()).unwrap();
        assert!(!w.opened(local, ready(())));
        assert!(w.compact());
        assert!(w.opened(SHORT_RTT, pending::<()>()));
        assert!(!w.compact());
    }
}
