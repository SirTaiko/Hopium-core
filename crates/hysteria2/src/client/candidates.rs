//! Race authenticated handshakes, never the caller's payload.
use crate::invalid;
use std::{
    collections::{HashSet, VecDeque},
    future::poll_fn,
    io,
    net::SocketAddr,
    task::Poll,
    time::Duration,
};
use tokio::time::{Instant, sleep_until, timeout_at};

/// The resolver has already filtered families and put the preferred one
/// first. Keep its order within each family and the first path per address.
pub(super) async fn race<T, R, F: Future<Output = io::Result<R>>>(
    candidates: impl IntoIterator<Item = (SocketAddr, T)>,
    deadline: Instant,
    mut attempt: impl FnMut(SocketAddr, T) -> F,
) -> io::Result<R> {
    let mut families = [VecDeque::new(), VecDeque::new()];
    let mut seen = HashSet::new();
    let mut next = 0;
    for (peer, path) in candidates {
        if seen.insert(peer) {
            let family = usize::from(peer.is_ipv6());
            if seen.len() == 1 {
                next = family;
            }
            families[family].push_back((peer, path));
        }
    }
    let mut left = seen.len();
    drop(seen);
    if left == 1 {
        let (peer, path) = families[next].pop_front().unwrap();
        if Instant::now() >= deadline {
            return Err(io::ErrorKind::TimedOut.into());
        }
        return timeout_at(deadline, attempt(peer, path))
            .await
            .inspect_err(|_| crate::diagnostics::expired("client.candidate"))?;
    }
    let mut pending = VecDeque::with_capacity(2);
    let mut launch = Instant::now();
    let mut last = invalid("no reachable QUIC endpoint");
    loop {
        let now = Instant::now();
        if now >= deadline {
            crate::diagnostics::expired("client.race");
            return Err(io::ErrorKind::TimedOut.into());
        }
        if pending.len() < 2 && left != 0 && now >= launch {
            let (peer, path) = families[next]
                .pop_front()
                .or_else(|| families[1 - next].pop_front())
                .unwrap();
            next = 1 - next;
            // Reserve a slice of the remaining time per pair. Rotate
            // attempts only while there are untried addresses.
            let pairs = (left + pending.len()).div_ceil(2);
            let budget = if pairs == 1 {
                deadline - now
            } else {
                ((deadline - now) / u32::try_from(pairs).unwrap_or(u32::MAX))
                    .min(Duration::from_secs(2))
            };
            pending.push_back((now + budget, Box::pin(attempt(peer, path))));
            left -= 1;
            launch = now + Duration::from_millis(250).min(budget / 4);
        }
        if pending.is_empty() {
            return Err(last);
        }
        let wake = if left == 0 {
            deadline
        } else if pending.len() == 2 {
            pending[0].0
        } else {
            launch
        };
        // At most two local futures. Dropping the race cancels both. Only
        // evict an older attempt when a new one actually needs its slot.
        tokio::select! {
            biased;
            (slot, result) = poll_fn(|cx| {
                for (i, (_, future)) in pending.iter_mut().enumerate() {
                    if let Poll::Ready(result) = future.as_mut().poll(cx) {
                        return Poll::Ready((i, result));
                    }
                }
                Poll::Pending
            }) => {
                match result {
                    Ok(winner) => return Ok(winner),
                    Err(e) if e.kind() == io::ErrorKind::PermissionDenied => return Err(e),
                    Err(e) => last = e,
                }
                pending.remove(slot);
                launch = Instant::now();
            }
            _ = sleep_until(wake) => {
                if pending.len() == 2 && left != 0 {
                    pending.pop_front();
                    launch = Instant::now();
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        cell::Cell,
        future::{pending, ready},
    };

    fn peer(v6: bool, port: u16) -> SocketAddr {
        let ip = if v6 { "::1" } else { "127.0.0.1" };
        SocketAddr::new(ip.parse().unwrap(), port)
    }

    struct Attempt<'a>(&'a Cell<usize>);
    impl<'a> Attempt<'a> {
        fn start(active: &'a Cell<usize>) -> Self {
            active.set(active.get() + 1);
            assert!(active.get() <= 2);
            Self(active)
        }
    }
    impl Drop for Attempt<'_> {
        fn drop(&mut self) {
            self.0.set(self.0.get() - 1);
        }
    }

    #[tokio::test(start_paused = true)]
    async fn preferred_family_alternates_and_immediate_errors_do_not_delay_the_winner() {
        for v6 in [true, false] {
            let peers = [
                (peer(v6, 1), 1),
                (peer(v6, 2), 2),
                (peer(v6, 1), 99),
                (peer(v6, 3), 3),
                (peer(!v6, 4), 4),
                (peer(!v6, 5), 5),
                (peer(v6, 6), 6),
            ];
            let now = Instant::now();
            let mut tried = Vec::new();
            let winner = race(peers, now + crate::DEADLINE, |addr, path| {
                tried.push(path);
                ready(if path == 3 {
                    Ok((addr, path))
                } else {
                    Err(io::ErrorKind::NetworkUnreachable.into())
                })
            })
            .await
            .unwrap();
            assert_eq!(winner, (peer(v6, 3), 3));
            assert_eq!(tried, [1, 4, 2, 5, 3]);
            assert_eq!(Instant::now(), now);
        }
    }

    #[tokio::test(start_paused = true)]
    async fn silent_pairs_leave_time_for_the_last_endpoint_even_after_slow_dns() {
        for (n, remaining) in [(3, 10_000), (5, 1_200), (12, 4_000), (24, 6_000)] {
            let active = Cell::new(0);
            let mut starts = Vec::new();
            let now = Instant::now();
            let end = now + Duration::from_millis(remaining);
            let winner = race((1..=n).map(|p| (peer(true, p), p)), end, |addr, path| {
                let guard = Attempt::start(&active);
                assert!(addr.is_ipv6());
                starts.push(Instant::now() - now);
                async move {
                    let _guard = guard;
                    if path != n {
                        return pending().await;
                    }
                    tokio::time::sleep(Duration::from_millis(100)).await;
                    Ok(path)
                }
            })
            .await
            .unwrap();
            assert_eq!(winner, n);
            assert_eq!(starts.len(), usize::from(n));
            assert!(starts[1] <= Duration::from_millis(250));
            assert!(Instant::now() < end);
            assert_eq!(active.get(), 0);
        }
    }

    #[tokio::test(start_paused = true)]
    async fn last_pending_attempt_keeps_the_remainder_after_a_fast_error() {
        let start = Instant::now();
        let endpoints = (1..=3).map(|p| (peer(false, p), p));
        let result = race(endpoints, start + crate::DEADLINE, |_, id| async move {
            match id {
                1 => pending().await,
                2 => {
                    tokio::time::sleep(Duration::from_secs(3)).await;
                    Ok(id)
                }
                _ => Err(io::ErrorKind::ConnectionRefused.into()),
            }
        })
        .await;
        assert_eq!(result.unwrap(), 2);
        assert!(Instant::now() - start < Duration::from_secs(4));
    }

    #[tokio::test(start_paused = true)]
    async fn cancellation_deadline_and_auth_rejection_drop_all_attempts() {
        let active = Cell::new(0);
        let candidates = || (1..=5).map(|p| (peer(false, p), p));
        let start = Instant::now();
        let end = start + Duration::from_secs(3);
        let silent = |_: SocketAddr, _| {
            let guard = Attempt::start(&active);
            async move {
                let _guard = guard;
                pending::<io::Result<()>>().await
            }
        };
        {
            let race = race(candidates(), end, silent);
            tokio::pin!(race);
            assert!(futures_util::poll!(&mut race).is_pending());
            tokio::time::advance(Duration::from_millis(250)).await;
            assert!(futures_util::poll!(&mut race).is_pending());
            assert_eq!(active.get(), 2);
        }
        assert_eq!(active.get(), 0);
        let err = race(candidates(), end, silent).await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::TimedOut);
        assert!(Instant::now() <= end + Duration::from_millis(1));
        assert_eq!(active.get(), 0);
        let mut started = 0;
        let err = race(candidates(), Instant::now() + crate::DEADLINE, |_, id| {
            started += 1;
            let guard = Attempt::start(&active);
            async move {
                let _guard = guard;
                if id == 1 {
                    return pending().await;
                }
                Err::<(), _>(io::Error::from(io::ErrorKind::PermissionDenied))
            }
        })
        .await
        .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
        assert_eq!(started, 2);
        assert_eq!(active.get(), 0);
    }
}
