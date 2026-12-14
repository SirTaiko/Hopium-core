//! Coalesce concurrent uploads into one short-lived process timer request.
//! Without a host polling with_windows_upload_timer, activity is ignored.
use std::{
    sync::atomic::{AtomicU8, Ordering::Relaxed},
    time::Duration,
};
use tokio::sync::Notify;

const TICK: Duration = Duration::from_millis(500);
const OFF: u8 = 0;
const IDLE: u8 = 1;
const HELD: u8 = 2;
const BUSY: u8 = 3;

pub(super) fn eligible(min_rtt: Duration, control: crate::CongestionControl) -> bool {
    min_rtt >= Duration::from_millis(10) && matches!(control, crate::CongestionControl::Bbr(_))
}

struct Activity {
    state: AtomicU8,
    start: Notify,
}

struct Watch<'a>(&'a Activity);

impl Drop for Watch<'_> {
    fn drop(&mut self) {
        self.0.state.store(OFF, Relaxed);
    }
}

impl Activity {
    const fn new() -> Self {
        Self {
            state: AtomicU8::new(OFF),
            start: Notify::const_new(),
        }
    }

    fn upload(&self, n: usize) {
        // A DNS request, an ACK or a failed write cannot acquire the timer.
        if n < 8192 {
            return;
        }
        // The atomic is the entire state. No data crosses this boundary.
        // On the steady path most calls only load BUSY (or OFF).
        let mut state = self.state.load(Relaxed);
        while matches!(state, IDLE | HELD) {
            match self
                .state
                .compare_exchange_weak(state, BUSY, Relaxed, Relaxed)
            {
                Ok(IDLE) => {
                    self.start.notify_one();
                    return;
                }
                Ok(_) => return,
                Err(observed) => state = observed,
            }
        }
    }

    async fn monitor<G>(&self, acquire: impl Fn() -> Option<G>) {
        if self
            .state
            .compare_exchange(OFF, IDLE, Relaxed, Relaxed)
            .is_err()
        {
            return;
        }
        let _watch = Watch(self);
        loop {
            self.start.notified().await;
            // A previous task may have been cancelled after notification.
            if self
                .state
                .compare_exchange(BUSY, HELD, Relaxed, Relaxed)
                .is_err()
            {
                continue;
            }
            let Some(_guard) = acquire() else { return };
            loop {
                tokio::time::sleep(TICK).await;
                if self
                    .state
                    .compare_exchange(HELD, IDLE, Relaxed, Relaxed)
                    .is_ok()
                {
                    break;
                }
                // Another large write occurred during the last interval.
                self.state.store(HELD, Relaxed);
            }
        }
    }
}

#[cfg(windows)]
static ACTIVITY: Activity = Activity::new();

#[cfg(windows)]
pub(super) fn upload(n: usize) {
    ACTIVITY.upload(n)
}

#[cfg(windows)]
struct Resolution;
#[cfg(windows)]
impl Resolution {
    fn request() -> Option<Self> {
        // SAFETY: this operation takes a period in milliseconds. Each
        // successful call creates exactly one matching guard.
        if unsafe { windows_sys::Win32::Media::timeBeginPeriod(1) } == 0 {
            Some(Self)
        } else {
            None
        }
    }
}
#[cfg(windows)]
impl Drop for Resolution {
    fn drop(&mut self) {
        // SAFETY: balance this guard's successful one-millisecond request.
        unsafe {
            windows_sys::Win32::Media::timeEndPeriod(1);
        }
    }
}

/// Opt in to a process-wide 1 ms timer request during sustained Hysteria2
/// uploads over BBR paths with at least 10 ms minimum RTT. Call once around
/// the application loop on a Tokio runtime with time enabled. Dropping this
/// future ends the request. A second simultaneous wrapper runs its work
/// without installing another monitor.
///
/// The CLI uses this on Windows 10 version 2004 and later. Earlier Windows
/// versions can change the global clock for other processes and are skipped.
/// The default embedded engine does not request timer changes.
#[cfg(windows)]
pub async fn with_windows_upload_timer<F: std::future::Future>(work: F) -> F::Output {
    use windows_sys::{
        Wdk::System::SystemServices::RtlGetVersion,
        Win32::System::SystemInformation::OSVERSIONINFOW,
    };
    let mut info = OSVERSIONINFOW {
        dwOSVersionInfoSize: std::mem::size_of::<OSVERSIONINFOW>() as u32,
        ..Default::default()
    };
    // SAFETY: RtlGetVersion writes only to the initialized caller-owned
    // structure whose size is supplied in its first field.
    if unsafe { RtlGetVersion(&mut info) } != 0 || info.dwBuildNumber < 19041 {
        return work.await;
    }
    tokio::pin!(work);
    tokio::select! {
        result=&mut work=>result,
        ()=ACTIVITY.monitor(Resolution::request)=>work.await,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::CongestionControl;
    use std::{sync::Arc, sync::atomic::AtomicUsize};

    #[test]
    fn short_rtt_and_fixed_rate_do_not_request_precision() {
        let bbr = CongestionControl::Bbr(Default::default());
        assert!(!eligible(Duration::from_millis(9), bbr));
        assert!(eligible(Duration::from_millis(10), bbr));
        assert!(!eligible(
            Duration::from_millis(170),
            CongestionControl::Brutal {
                bytes_per_second: 1_000_000
            }
        ));
    }

    #[tokio::test(start_paused = true)]
    async fn idle_cancellation_and_concurrent_uploads_balance_requests() {
        struct Lease(Arc<AtomicUsize>);
        impl Drop for Lease {
            fn drop(&mut self) {
                self.0.fetch_sub(1, Relaxed);
            }
        }
        let a = Arc::new(Activity::new());
        let count = Arc::new(AtomicUsize::new(0));
        a.upload(16384);
        assert_eq!(a.state.load(Relaxed), OFF);
        let activity = a.clone();
        let held = count.clone();
        let task = tokio::spawn(async move {
            activity
                .monitor(|| {
                    held.fetch_add(1, Relaxed);
                    Some(Lease(held.clone()))
                })
                .await;
        });
        tokio::task::yield_now().await;
        a.upload(8191);
        assert_eq!(a.state.load(Relaxed), IDLE);
        a.upload(8192);
        tokio::task::yield_now().await;
        assert_eq!(count.load(Relaxed), 1);
        for _ in 0..100 {
            a.upload(32768)
        }
        tokio::time::advance(TICK).await;
        tokio::task::yield_now().await;
        assert_eq!(count.load(Relaxed), 1);
        tokio::time::advance(TICK).await;
        tokio::task::yield_now().await;
        assert_eq!(count.load(Relaxed), 0);
        a.upload(16384);
        tokio::task::yield_now().await;
        assert_eq!(count.load(Relaxed), 1);
        task.abort();
        let _ = task.await;
        assert_eq!(a.state.load(Relaxed), OFF);
        assert_eq!(count.load(Relaxed), 0);
    }

    #[tokio::test]
    async fn a_failed_request_releases_the_single_monitor_slot() {
        let activity = Activity::new();
        let fail = activity.monitor(|| None::<()>);
        tokio::pin!(fail);
        assert!(futures_util::poll!(&mut fail).is_pending());
        activity.monitor(|| Some(())).await;
        assert_eq!(activity.state.load(Relaxed), IDLE);
        activity.upload(8192);
        fail.await;
        assert_eq!(activity.state.load(Relaxed), OFF);
    }

    #[cfg(windows)]
    #[tokio::test]
    async fn windows_application_scope_releases_the_timer_on_exit() {
        // Keep the application pending while polling the monitor. A yield
        // inside the application doesn't guarantee the other select! branch
        // was polled before execution resumes.
        let (finish, work) = tokio::sync::oneshot::channel();
        let scope = with_windows_upload_timer(work);
        tokio::pin!(scope);
        assert!(futures_util::poll!(&mut scope).is_pending());
        if ACTIVITY.state.load(Relaxed) == OFF {
            return; // Windows versions using a global timer are excluded.
        }
        assert_eq!(ACTIVITY.state.load(Relaxed), IDLE);
        upload(8192);
        assert_eq!(ACTIVITY.state.load(Relaxed), BUSY);
        assert!(futures_util::poll!(&mut scope).is_pending());
        assert_eq!(ACTIVITY.state.load(Relaxed), HELD);
        finish.send(()).unwrap();
        scope.await.unwrap();
        assert_eq!(ACTIVITY.state.load(Relaxed), OFF);
    }
}
