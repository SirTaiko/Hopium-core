use super::super::ip;
use super::*;
use std::sync::atomic::Ordering;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

/// Drive the passive endpoint with a deterministic clock and real wire bytes.
/// Each reply goes back through the parser before the simulated peer sees it.
struct Peer {
    tcp: Stack,
    key: Key,
    seq: u32,
    ack: u32,
    win: u16,
    now: Instant,
    link: Link,
    out: Output<'static>,
    stream: Option<Stream>,
}

impl Peer {
    fn new(v6: bool) -> Self {
        let (app, target) = if v6 {
            ("[fd00::1]:23456", "[2001:db8::1]:443")
        } else {
            ("192.0.2.1:23456", "198.51.100.41:443")
        };
        Self {
            tcp: Stack::new(Optimisation::Client),
            key: Key {
                app: app.parse().unwrap(),
                target: target.parse().unwrap(),
            },
            seq: 0xffff_fff0,
            ack: 0,
            win: 65535,
            now: Instant::now(),
            link: Link {
                mtu: 1500,
                segments: 1,
            },
            out: Output::default(),
            stream: None,
        }
    }

    fn packet(&self, flags: u8, data: &[u8], options: &[u8]) -> Vec<u8> {
        let mut h = vec![0; 20];
        h[..2].copy_from_slice(&self.key.app.port().to_be_bytes());
        h[2..4].copy_from_slice(&self.key.target.port().to_be_bytes());
        h[4..8].copy_from_slice(&self.seq.to_be_bytes());
        h[8..12].copy_from_slice(&self.ack.to_be_bytes());
        h[12] = ((20 + options.len()) as u8 / 4) << 4;
        h[13] = flags;
        h[14..16].copy_from_slice(&self.win.to_be_bytes());
        h.extend_from_slice(options);
        h.extend_from_slice(data);
        let src = self.key.app.ip();
        let dst = self.key.target.ip();
        let sum = ip::transport_sum(src, dst, 6, &h);
        h[16..18].copy_from_slice(&sum.to_be_bytes());
        ip::base_packet(src, dst, 6, &h)
    }
    fn input(&mut self, packet: &[u8]) {
        let ip = Ip::parse(packet, false).unwrap();
        if let Some((stream, src, dst)) =
            self.tcp
                .input(ip, packet, false, self.link, self.now, &mut self.out)
        {
            assert_eq!(
                Key {
                    app: src,
                    target: dst
                },
                self.key
            );
            assert!(self.stream.replace(stream).is_none());
        }
    }
    fn send(&mut self, flags: u8, data: &[u8]) {
        self.input(&self.packet(flags, data, &[]))
    }
    fn next(&mut self) -> bool {
        for _ in 0..32 {
            if !self.out.bytes.is_empty() {
                return true;
            }
            let Some(event) = self.tcp.immediate(self.now) else {
                return false;
            };
            self.tcp.drive(event, self.link, self.now, &mut self.out);
        }
        panic!("endpoint kept scheduling itself without progress")
    }
    fn take(&mut self) -> Vec<u8> {
        assert!(self.next());
        let reply = std::mem::take(&mut self.out.bytes);
        let h = Ip::parse(&reply, false).unwrap();
        assert_eq!(h.src, self.key.target.ip());
        assert_eq!(h.dst, self.key.app.ip());
        let s = Segment::parse(h, &reply, false).unwrap();
        assert_eq!(
            s.key,
            Key {
                app: self.key.target,
                target: self.key.app
            }
        );
        assert!(reply.len() <= self.link.mtu);
        reply[h.header..].to_vec()
    }
    fn idle(&mut self) {
        assert!(!self.next(), "unexpected reply");
    }
    fn connect(&mut self) {
        let syn = self.packet(SYN, &[], &[2, 4, 5, 180, 1, 3, 3, 5]);
        self.input(&syn);
        let reply = self.take();
        assert_eq!(reply[13], SYN | ACK);
        assert_eq!(reply[12], 7 << 4);
        assert_eq!(ip::u16be(&reply[22..]), self.key.mss(self.link.mtu) as u16);
        assert_eq!(&reply[24..], [1, 3, 3, 4]);
        self.ack = wire::u32be(&reply[4..]).wrapping_add(1);
        self.seq = self.seq.wrapping_add(1);
        assert_eq!(wire::u32be(&reply[8..]), self.seq);
        assert!(self.stream.is_none());
        self.send(ACK, &[]);
        assert!(self.stream.is_some());
        // The first window update advertises the scaled receive window.
        assert_eq!(ip::u16be(&self.take()[14..]), 32768);
        self.idle();
    }
}

#[test]
fn handshake_requires_exact_ack_and_retransmits_without_opening_a_relay() {
    let mut p = Peer::new(false);
    p.send(SYN, &[]);
    let syn = p.take();
    assert_eq!(&syn[20..], [2, 4, 5, 180]);
    p.send(SYN, &[]);
    assert_eq!(p.take(), syn);
    p.now += Duration::from_secs(1);
    assert_eq!(p.take(), syn);
    p.seq = p.seq.wrapping_add(1);
    p.ack = wire::u32be(&syn[4..]).wrapping_add(2);
    p.send(ACK, b"bad");
    assert_eq!(p.take()[13], RST);
    assert!(p.stream.is_none());
    for _ in 0..4 {
        p.now += Duration::from_secs(20);
        if p.next() {
            assert_eq!(p.take(), syn);
        }
    }
    assert_eq!(p.tcp.active, 0);
    assert!(p.tcp.entries.is_empty() && p.tcp.timers.is_empty());
}

#[test]
fn invalid_options_checksums_and_non_syn_packets_never_allocate_state() {
    let mut p = Peer::new(true);
    for opt in [[2, 0, 0, 0], [2, 4, 0, 0], [3, 4, 5, 6], [9, 9, 1, 1]] {
        p.input(&p.packet(SYN, &[], &opt));
        p.idle();
    }
    let mut b = p.packet(SYN, &[], &[]);
    b[56] ^= 1;
    p.input(&b);
    p.idle();
    p.send(ACK, &[]);
    let reset = p.take();
    assert_eq!(reset[13], RST);
    assert_eq!(wire::u32be(&reset[4..]), p.ack);
    p.send(RST, &[]);
    p.idle();
    assert_eq!(p.tcp.active, 0);
}

#[tokio::test]
async fn wrap_overlap_reordering_and_early_fin_are_exactly_once() {
    for v6 in [false, true] {
        let mut p = Peer::new(v6);
        p.connect();
        let first = p.seq;
        p.seq = first.wrapping_add(12);
        p.send(ACK | FIN, b"mnopqrstuv");
        assert_eq!(wire::u32be(&p.take()[8..]), first);
        let mut stream = p.stream.take().unwrap();
        let mut buf = [0; 32];
        assert!(futures_util::poll!(std::pin::pin!(stream.read(&mut buf))).is_pending());
        p.seq = first.wrapping_add(4);
        p.send(ACK, b"efghijklXXXX");
        assert_eq!(wire::u32be(&p.take()[8..]), first);
        p.seq = first;
        p.send(ACK, b"abcdYY");
        let end = first.wrapping_add(23);
        assert_eq!(wire::u32be(&p.take()[8..]), end);
        p.send(ACK, b"abcdYY");
        assert_eq!(wire::u32be(&p.take()[8..]), end);
        assert_eq!(stream.read(&mut buf).await.unwrap(), 22);
        assert_eq!(&buf[..22], b"abcdefghijklmnopqrstuv");
        assert_eq!(stream.read(&mut buf).await.unwrap(), 0);
        stream.write_all(b"reply").await.unwrap();
        stream.shutdown().await.unwrap();
        drop(stream);
        let reply = p.take();
        assert_eq!(reply[13], ACK | wire::PSH | FIN);
        assert_eq!(&reply[20..], b"reply");
        p.seq = end;
        p.ack = p.ack.wrapping_add(6);
        p.send(ACK, &[]);
        p.idle();
        assert_eq!(p.tcp.active, 0);
        assert_eq!(p.tcp.budget.load(Ordering::Relaxed), 64 * 1024 * 1024);
        assert!(p.tcp.entries.is_empty());
        assert!(p.tcp.timers.is_empty());
    }
}

#[tokio::test]
async fn passive_close_releases_the_tuple_only_after_the_last_ack() {
    for v6 in [false, true] {
        let mut p = Peer::new(v6);
        let old_syn = p.seq;
        p.connect();
        p.now += Duration::from_secs(73);
        p.send(ACK | FIN, &[]);
        p.seq = p.seq.wrapping_add(1);
        assert_eq!(wire::u32be(&p.take()[8..]), p.seq);
        let mut stream = p.stream.take().unwrap();
        assert_eq!(stream.read(&mut [0]).await.unwrap(), 0);
        stream.shutdown().await.unwrap();
        drop(stream);
        let fin = p.take();
        assert_eq!(fin[13], ACK | FIN);
        // A missing ACK must still trigger a retransmit while in LAST-ACK.
        p.now += Duration::from_secs(2);
        assert_eq!(p.take(), fin);
        assert_eq!(p.tcp.active, 1);
        p.ack = p.ack.wrapping_add(1);
        p.send(ACK, &[]);
        p.idle();
        assert_eq!(p.tcp.active, 0);

        // The application's next ISN can lie on the other side of the
        // serial-number half range. The previous LAST-ACK is over.
        p.now += Duration::from_secs(77);
        p.seq = old_syn.wrapping_add(2_375_000_000);
        p.ack = 0;
        p.connect();
        p.send(ACK, b"new");
        let mut data = [0; 3];
        p.stream
            .as_mut()
            .unwrap()
            .read_exact(&mut data)
            .await
            .unwrap();
        assert_eq!(&data, b"new");
    }
}

#[tokio::test]
async fn active_and_simultaneous_close_keep_time_wait_and_ack_duplicate_fin() {
    for (v6, simultaneous) in [(false, false), (true, false), (false, true), (true, true)] {
        let mut p = Peer::new(v6);
        p.connect();
        let mut stream = p.stream.take().unwrap();
        stream.shutdown().await.unwrap();
        assert_eq!(p.take()[13], ACK | FIN);
        if !simultaneous {
            p.ack = p.ack.wrapping_add(1);
            p.send(ACK, &[]);
            p.idle();
        }
        let last = p.seq;
        p.send(ACK | FIN, &[]);
        let end = last.wrapping_add(1);
        assert_eq!(wire::u32be(&p.take()[8..]), end);
        if simultaneous {
            p.ack = p.ack.wrapping_add(1);
            p.seq = end;
            p.send(ACK, &[]);
        }
        drop(stream);
        p.idle();
        assert_eq!(p.tcp.active, 0);
        assert!(matches!(p.tcp.entries[&p.key].state, State::Wait { .. }));
        p.now += TIME_WAIT / 2;
        p.seq = last;
        p.send(ACK | FIN, &[]);
        let reply = p.take();
        assert_eq!(reply[13], ACK);
        assert_eq!(wire::u32be(&reply[8..]), end);
        p.now += TIME_WAIT / 2;
        p.idle();
        assert_eq!(p.tcp.entries.len(), 1);
        p.now += TIME_WAIT / 2;
        p.idle();
        assert!(p.tcp.entries.is_empty());
        assert!(p.tcp.timers.is_empty());
    }
}

#[tokio::test]
async fn resend_missing_segment_then_advance_after_partial_ack() {
    let mut p = Peer::new(false);
    p.connect();
    let data: Vec<_> = (0..4400).map(|i| (i % 251) as u8).collect();
    p.stream.as_mut().unwrap().write_all(&data).await.unwrap();
    let a = p.take();
    let b = p.take();
    let c = p.take();
    let d = p.take();
    assert_eq!([&a[20..], &b[20..], &c[20..], &d[20..]].concat(), data);
    for _ in 0..3 {
        p.send(ACK, &[]);
    }
    assert_eq!(&p.take()[20..], &a[20..]);
    p.ack = p.ack.wrapping_add(1460);
    p.send(ACK, &[]);
    assert_eq!(&p.take()[20..], &b[20..]);
    p.ack = p.ack.wrapping_add(2940);
    p.send(ACK, &[]);
    p.now += Duration::from_secs(2);
    p.idle();
    assert_eq!(
        p.stream.as_ref().unwrap().buffers.lock().unwrap().tx.len(),
        0
    );
}

#[tokio::test]
async fn unanswered_zero_window_probes_do_not_keep_an_abandoned_stream_alive() {
    let mut p = Peer::new(false);
    p.win = 0;
    p.connect();
    let mut stream = p.stream.take().unwrap();
    stream.write_all(b"waiting").await.unwrap();
    p.idle();
    let start = p.now;
    // Let every real stack timer fire. Never acknowledge a probe.
    while p.now.duration_since(start) <= IDLE + Duration::from_secs(60) {
        p.now = p.tcp.timers.first().unwrap().0;
        if !p.next() {
            continue;
        }
        let segment = p.take();
        if segment[13] & RST != 0 {
            assert!(p.now.duration_since(start) >= IDLE);
            assert_eq!(
                stream.read_u8().await.unwrap_err().kind(),
                io::ErrorKind::TimedOut
            );
            assert_eq!(p.tcp.active, 0);
            return;
        }
        assert_eq!(&segment[20..], b"w");
    }
    panic!("our own probes kept a silent peer alive beyond the idle timeout");
}

#[tokio::test]
async fn zero_window_replies_keep_the_connection_alive_until_it_reopens() {
    let mut p = Peer::new(true);
    p.win = 0;
    p.connect();
    let mut stream = p.stream.take().unwrap();
    stream.write_all(b"waiting").await.unwrap();
    p.idle();
    let start = p.now;
    while p.now.duration_since(start) < IDLE + Duration::from_secs(60) {
        p.now = p.tcp.timers.first().unwrap().0;
        if p.next() {
            assert_eq!(&p.take()[20..], b"w");
            p.send(ACK, &[]);
        }
    }
    p.win = 1;
    p.send(ACK, &[]);
    assert_eq!(&p.take()[20..], b"w");
    assert_eq!(&p.take()[20..], b"aiting");
}

#[tokio::test]
async fn zero_window_reopens_and_fin_is_retransmitted() {
    let mut p = Peer::new(false);
    p.win = 0;
    p.connect();
    let stream = p.stream.as_mut().unwrap();
    stream.write_all(b"abc").await.unwrap();
    stream.shutdown().await.unwrap();
    p.idle();
    p.now += Duration::from_secs(1);
    assert_eq!(&p.take()[20..], b"a");
    p.win = 1;
    p.send(ACK, &[]);
    assert_eq!(&p.take()[20..], b"a");
    let last = p.take();
    assert_eq!(&last[20..], b"bc");
    assert_eq!(last[13] & FIN, FIN);
    p.ack = p.ack.wrapping_add(3);
    p.send(ACK, &[]);
    p.now += Duration::from_secs(2);
    let fin = p.take();
    assert_eq!(fin[13], ACK | FIN);
    assert_eq!(wire::u32be(&fin[4..]), p.ack);
}

#[tokio::test]
async fn exact_reset_aborts_stream_and_off_sequence_reset_does_not() {
    let mut p = Peer::new(false);
    p.connect();
    p.seq = p.seq.wrapping_add(1);
    p.send(RST, &[]);
    assert_eq!(p.take()[13], ACK);
    p.seq = p.seq.wrapping_sub(1);
    p.send(RST, &[]);
    p.idle();
    let mut s = p.stream.take().unwrap();
    assert_eq!(
        s.read_u8().await.unwrap_err().kind(),
        io::ErrorKind::ConnectionReset
    );
    assert!(s.write_u8(0).await.is_err());
    assert_eq!(p.tcp.active, 0);
}

#[tokio::test]
async fn read_reopens_the_window_without_waiting_for_more_input() {
    let mut p = Peer::new(true);
    p.connect();
    let mut stream = p.stream.take().unwrap();
    let total = p.tcp.settings.rx_limit;
    let block = vec![0x4c; 16384];
    for _ in 0..total / block.len() {
        p.send(ACK, &block);
        p.seq = p.seq.wrapping_add(block.len() as u32);
        let reply = p.take();
        assert_eq!(wire::u32be(&reply[8..]), p.seq);
    }
    assert_eq!(stream.buffers.lock().unwrap().readable, total);
    p.send(ACK, &[1]);
    let zero = p.take();
    assert_eq!(wire::u32be(&zero[8..]), p.seq);
    assert_eq!(ip::u16be(&zero[14..]), 0);
    let mut buf = vec![0; total];
    stream.read_exact(&mut buf).await.unwrap();
    assert!(buf.iter().all(|&x| x == 0x4c));
    let win = p.take();
    assert_eq!(ip::u16be(&win[14..]), 32768);
    assert_eq!(wire::u32be(&win[8..]), p.seq);
    p.send(ACK, &[1]);
    assert_eq!(stream.read_u8().await.unwrap(), 1);
}

#[tokio::test]
async fn writer_backpressure_lifts_only_after_ack_and_ack_beyond_nxt_is_ignored() {
    let mut p = Peer::new(false);
    p.connect();
    let mut stream = p.stream.take().unwrap();
    stream
        .write_all(&vec![19; p.tcp.settings.tx_limit])
        .await
        .unwrap();
    assert!(futures_util::poll!(std::pin::pin!(stream.write(&[33]))).is_pending());
    let first = p.take();
    assert_eq!(wire::u32be(&first[4..]), p.ack);
    let start = p.ack;
    p.ack = start.wrapping_add(65536);
    p.send(ACK, b"invalid acknowledgment");
    assert_eq!(
        stream.buffers.lock().unwrap().tx.len(),
        p.tcp.settings.tx_limit
    );
    assert_eq!(stream.buffers.lock().unwrap().readable, 0);
    p.ack = start.wrapping_add(1460);
    p.send(ACK, &[]);
    assert_eq!(stream.write(&[33]).await.unwrap(), 1);
    assert_eq!(
        stream.buffers.lock().unwrap().tx.len(),
        p.tcp.settings.tx_limit - 1459
    );
}

#[tokio::test]
async fn loss_on_last_segment_uses_timer_and_not_a_duplicate_delivery() {
    let mut p = Peer::new(false);
    p.connect();
    let buf = vec![0xa0; 1400];
    p.stream.as_mut().unwrap().write_all(&buf).await.unwrap();
    let lost = p.take();
    p.now += Duration::from_millis(999);
    p.idle();
    p.now += Duration::from_millis(1);
    let retry = p.take();
    assert_eq!(retry, lost);
    p.ack = p.ack.wrapping_add(buf.len() as u32);
    p.send(ACK, &[]);
    p.send(ACK, &[]);
    p.now += Duration::from_secs(3);
    p.idle();
    assert_eq!(p.tcp.timers.len(), 1);
}

#[tokio::test]
async fn mtu_quote_has_to_match_sent_sequence_and_resizes_the_retry() {
    for v6 in [false, true] {
        let mut p = Peer::new(v6);
        p.connect();
        p.stream
            .as_mut()
            .unwrap()
            .write_all(&[0x11; 1440])
            .await
            .unwrap();
        assert!(p.next());
        let lost = std::mem::take(&mut p.out.bytes);
        let header = Ip::parse(&lost, false).unwrap();
        let mut quote = lost[..header.header + 8].to_vec();
        let seq = wire::u32be(&quote[header.header + 4..]);
        quote[header.header + 4..].copy_from_slice(&seq.wrapping_sub(1).to_be_bytes());
        p.tcp.path_mtu(header, &quote, 1280);
        p.idle();
        p.tcp.path_mtu(header, &lost[..header.header + 8], 1280);
        let resend = p.take();
        assert_eq!(resend.len() + header.header, 1280);
        assert_eq!(wire::u32be(&resend[4..]), seq);
        assert_eq!(&resend[20..], &lost[header.header + 20..1280]);
    }
}

#[tokio::test]
async fn abort_releases_memory_and_stale_notifications_do_not_touch_reused_tuple() {
    let mut p = Peer::new(true);
    p.connect();
    let client = p.seq;
    let mut old = p.stream.take().unwrap();
    old.write_all(b"old").await.unwrap();
    p.send(RST, &[]);
    assert_eq!(p.tcp.budget.load(Ordering::Relaxed), 64 * 1024 * 1024);
    p.seq = client.wrapping_add(2000);
    p.connect();
    drop(old);
    p.idle();
    assert_eq!(p.tcp.active, 1);
    drop(p.stream.take());
    let abort = p.take();
    assert_eq!(abort[13], RST);
    assert_eq!(p.tcp.active, 0);
    assert!(p.tcp.timers.is_empty());
}

#[tokio::test]
async fn byte_budget_limits_an_out_of_order_gap_and_unblocks_reader() {
    let mut p = Peer::new(false);
    p.tcp.budget = Arc::new(AtomicUsize::new(4096));
    p.connect();
    p.seq = p.seq.wrapping_add(5000);
    p.send(ACK, b"gap");
    assert_eq!(p.take()[13], RST);
    assert_eq!(
        p.stream
            .as_mut()
            .unwrap()
            .read_u8()
            .await
            .unwrap_err()
            .kind(),
        io::ErrorKind::OutOfMemory
    );
    assert_eq!(p.tcp.budget.load(Ordering::Relaxed), 4096);
    assert_eq!(p.tcp.active, 0);
}

#[tokio::test]
async fn out_of_order_stream_with_repeats_has_no_holes_or_extra_bytes() {
    let mut p = Peer::new(true);
    p.connect();
    let first = p.seq;
    let payload: Vec<u8> = (0..65531usize)
        .map(|i| (i.wrapping_mul(73) ^ i.rotate_right(6)) as u8)
        .collect();
    let mut observed = Vec::new();
    for index in (0..payload.len()).step_by(8000) {
        for order in [7, 1, 6, 6, 3, 2, 4, 0, 1, 5] {
            let at = index + order * 1000;
            if at >= payload.len() {
                continue;
            }
            let end = (at + 1000).min(payload.len());
            p.seq = first.wrapping_add(at as u32);
            p.send(ACK, &payload[at..end]);
            let current = p.take();
            let ack = wire::u32be(&current[8..]).wrapping_sub(first) as usize;
            if ack > observed.len() {
                let n = ack - observed.len();
                let mut part = vec![0; n];
                p.stream
                    .as_mut()
                    .unwrap()
                    .read_exact(&mut part)
                    .await
                    .unwrap();
                observed.extend(part);
            }
        }
    }
    assert_eq!(observed.len(), payload.len());
    assert_eq!(observed, payload);
}

#[test]
fn handshake_flood_is_bounded_and_deadlines_release_every_slot() {
    let mut p = Peer::new(false);
    p.tcp.settings.flows = 16;
    for port in 1..=64 {
        p.key.app.set_port(port);
        p.send(SYN, &[]);
        assert_eq!(p.take()[13], if port <= 16 { SYN | ACK } else { RST | ACK });
    }
    assert_eq!(p.tcp.timers.len(), 16);
    for retry in 0..5 {
        p.now += Duration::from_secs(32);
        let mut ports = BTreeSet::new();
        while p.next() {
            let ip = Ip::parse(&p.out.bytes, false).unwrap();
            let reply = Segment::parse(ip, &p.out.bytes, false).unwrap();
            assert_eq!(reply.key.app, p.key.target);
            assert_eq!(reply.flags, SYN | ACK);
            assert!(ports.insert(reply.key.target.port()));
            p.out.clear();
        }
        let expected = if retry < 4 {
            (1..=16).collect()
        } else {
            BTreeSet::new()
        };
        assert_eq!(ports, expected);
    }
    assert_eq!(p.tcp.active, 0);
    assert!(p.tcp.timers.is_empty());
}

#[test]
fn checksum_matches_independent_reference_on_odd_slices_and_large_frames() {
    fn reference(pseudo: u16, tcp: &[u8]) -> u16 {
        let mut sum = u32::from(pseudo);
        for pair in tcp.chunks(2) {
            sum += u32::from(u16::from_be_bytes([
                pair[0],
                pair.get(1).copied().unwrap_or(0),
            ]));
        }
        while sum > 65535 {
            sum = (sum & 65535) + (sum >> 16);
        }
        !(sum as u16)
    }
    for v6 in [false, true] {
        let p = Peer::new(v6);
        for size in (0..=96).chain([
            511, 512, 513, 1280, 1401, 1460, 1500, 2048, 8191, 16384, 32769, 65495,
        ]) {
            let mut payload = vec![0xff; size];
            for pass in 0..2 {
                if pass == 1 {
                    for (n, x) in payload.iter_mut().enumerate() {
                        *x = (n ^ n.wrapping_mul(47).rotate_right(5)) as u8;
                    }
                }
                let mut packet = p.packet(ACK, &payload, &[]);
                let h = p.key.ip_len();
                let seed = wire::seed(&packet, h);
                assert_eq!(reference(seed, &packet[h..]), 0);
                packet[h + 16..h + 18].fill(0);
                let expected =
                    ip::transport_sum(p.key.app.ip(), p.key.target.ip(), 6, &packet[h..]);
                assert_eq!(reference(seed, &packet[h..]), expected);
                packet.insert(0, 0);
                assert_eq!(reference(seed, &packet[h + 1..]), expected);
            }
        }
    }
}

#[tokio::test]
async fn mtu_reduction_repairs_the_entire_unacknowledged_flight() {
    for v6 in [false, true] {
        let mut p = Peer::new(v6);
        p.connect();
        let data: Vec<_> = (0..13589).map(|i| (i % 251) as u8).collect();
        p.stream.as_mut().unwrap().write_all(&data).await.unwrap();
        assert!(p.next());
        let lost = std::mem::take(&mut p.out.bytes);
        let ip = Ip::parse(&lost, false).unwrap();
        while p.next() {
            p.take();
        }
        p.tcp.path_mtu(ip, &lost[..ip.header + 8], 1280);
        let mut got = Vec::new();
        while p.next() {
            let seg = p.take();
            assert!(seg.len() + ip.header <= 1280);
            assert_eq!(wire::u32be(&seg[4..]), p.ack.wrapping_add(got.len() as u32));
            got.extend_from_slice(&seg[20..]);
        }
        assert_eq!(got, data);
        p.ack = p.ack.wrapping_add(got.len() as u32);
        p.send(ACK, &[]);
        p.now += Duration::from_secs(3);
        p.idle();
        assert_eq!(
            p.stream.as_ref().unwrap().buffers.lock().unwrap().tx.len(),
            0
        );
    }
}

#[test]
fn closing_a_gap_can_release_bytes_beyond_the_scaled_window_edge() {
    let mut p = Peer::new(false);
    let mut r = Receive::new(0, 4);
    let mut b = Buffers::new(32, 32, p.tcp.budget.clone());
    assert_eq!(r.advertise(&mut b), 2);
    for (seq, data) in [(17, &[3; 15][..]), (0, &[1; 1][..]), (1, &[2; 16][..])] {
        p.seq = seq;
        let pkt = p.packet(ACK, data, &[]);
        let s = Segment::parse(Ip::parse(&pkt, false).unwrap(), &pkt, false).unwrap();
        assert!(r.acceptable(&s));
        r.accept(&mut b, &s).unwrap();
        r.advertise(&mut b);
    }
    assert_eq!(b.readable, 32);
    assert_eq!(r.next, 32);
    assert_eq!(r.advertise(&mut b), 0);
    let (a, z) = b.rx.slices(0, 32);
    assert_eq!(
        [a, z].concat(),
        [&[1; 1][..], &[2; 16][..], &[3; 15][..]].concat()
    );
}

#[tokio::test]
async fn direct_relay_handles_partial_writes_sniff_replay_and_simultaneous_half_close() {
    let mut p = Peer::new(true);
    p.connect();
    let stream = p.stream.take().unwrap();
    let prefix = bytes::BytesMut::from(&[0x42; 127][..]);
    p.send(ACK | FIN, &[0x55; 150]);
    let (remote, mut server) = tokio::io::duplex(7);
    let remote_data: Vec<u8> = (0..1800).map(|i| (i % 247) as u8).collect();
    let flow = stream.relay(Box::new(remote), prefix);
    let server_task = async {
        // Intentionally fill the other direction before reading the prefix.
        server.write_all(&remote_data).await.unwrap();
        server.shutdown().await.unwrap();
        let mut buf = Vec::new();
        server.read_to_end(&mut buf).await.unwrap();
        assert_eq!(buf, [&[0x42; 127][..], &[0x55; 150][..]].concat());
    };
    let (result, ()) = tokio::time::timeout(Duration::from_secs(2), async {
        tokio::join!(flow, server_task)
    })
    .await
    .unwrap();
    result.unwrap();
    let mut recv = Vec::new();
    let mut fins = 0;
    while p.next() {
        let seg = p.take();
        if seg[13] & FIN != 0 {
            fins += 1;
        }
        recv.extend_from_slice(&seg[20..]);
    }
    assert_eq!(recv, remote_data);
    assert_eq!(fins, 1);
}

#[test]
fn ring_preserves_unconfirmed_bytes_on_wrap_growth_and_release() {
    let budget = Arc::new(AtomicUsize::new(16384));
    let mut b = Buffers::new(16384, 16384, budget.clone());
    b.tx.reserve(512).unwrap();
    b.tx.append(&[1; 500]);
    b.tx.discard(456);
    b.tx.append(&[2; 110]);
    let expected = [&[1; 44][..], &[2; 110][..]].concat();
    let (a, z) = b.tx.slices(0, 154);
    assert_eq!([a, z].concat(), expected);
    b.tx.reserve(8192).unwrap();
    let (a, z) = b.tx.slices(0, 154);
    assert_eq!([a, z].concat(), expected);
    assert_eq!(budget.load(Ordering::Relaxed), 8192);
    b.tx.release();
    assert_eq!(budget.load(Ordering::Relaxed), 16384);
}

#[tokio::test]
async fn late_segment_across_ring_end_survives_growth_and_overlap() {
    let mut p = Peer::new(false);
    p.connect();
    let mut stream = p.stream.take().unwrap();
    p.send(ACK, &[1; 480]);
    let start = p.seq.wrapping_add(480);
    assert_eq!(wire::u32be(&p.take()[8..]), start);
    stream.read_exact(&mut [0; 450]).await.unwrap();

    // The next out-of-order range spans both ends of a 512-byte ring.
    p.seq = start.wrapping_add(19);
    p.send(ACK, &[3; 47]);
    assert_eq!(wire::u32be(&p.take()[8..]), start);
    assert_eq!(stream.buffers.lock().unwrap().readable, 30);
    p.seq = start;
    p.send(ACK | FIN, &[2; 700]);
    assert_eq!(wire::u32be(&p.take()[8..]), start.wrapping_add(701));
    let mut data = Vec::new();
    stream.read_to_end(&mut data).await.unwrap();
    assert_eq!(data, [&[1; 30][..], &[2; 19], &[3; 47], &[2; 634]].concat());
}

#[test]
fn scatter_output_matches_contiguous_on_wrap_and_ring_pressure() {
    struct Ring {
        accept: bool,
        slot: Mutex<Vec<u8>>,
    }
    impl wire::SegmentWriter for Ring {
        fn try_write(&self, h: &[u8], a: &[u8], b: &[u8]) -> std::io::Result<()> {
            if !self.accept {
                return Err(std::io::ErrorKind::WouldBlock.into());
            }
            let mut slot = self.slot.lock().unwrap();
            assert!(slot.is_empty());
            slot.extend_from_slice(h);
            slot.extend_from_slice(a);
            slot.extend_from_slice(b);
            Ok(())
        }
    }

    let payload: Vec<u8> = (0..1460).map(|i| (i * 181 + 73) as u8).collect();
    for ipv6 in [false, true] {
        let k = Peer::new(ipv6).key;
        let mut standard = Output::default();
        for accept in [false, true] {
            let ring = Ring {
                accept,
                slot: Mutex::new(Vec::new()),
            };
            let mut direct = Output {
                writer: Some(&ring),
                ..Default::default()
            };
            for len in [0, 1, 2, 7, 128, 1359, 1360, 1439, 1440] {
                let body = &payload[..len];
                standard.begin(k, 0xffff_fffe, 18, ACK, 123);
                standard.data(k, body, &[], None);
                let ip = Ip::parse(&standard.bytes, false).unwrap();
                assert_eq!(
                    Segment::parse(ip, &standard.bytes, false).unwrap().data,
                    body
                );
                for i in 0..=len {
                    let (left, right) = body.split_at(i);
                    direct.begin(k, 0xffff_fffe, 18, ACK, 123);
                    direct.data(k, left, right, None);
                    let mut slot = ring.slot.lock().unwrap();
                    if accept && i != 0 {
                        assert!(direct.bytes.is_empty());
                        assert_eq!(*slot, standard.bytes);
                        slot.clear();
                    } else {
                        assert!(slot.is_empty());
                        assert_eq!(direct.bytes, standard.bytes);
                    }
                    assert!(direct.gso.is_none());
                }
            }
            // Offloaded frames carry a partial checksum and must never be
            // submitted to a writer that accepts only complete IP datagrams.
            direct.begin(k, 1, 2, ACK, 300);
            direct.data(k, &payload[..101], &payload[101..], Some(1200));
            assert_eq!(direct.gso, Some(1200));
            assert!(ring.slot.lock().unwrap().is_empty());
        }
    }
}

#[test]
fn scatter_gso_preserves_partial_checksum_across_wrap_and_retry() {
    struct Writer {
        would_block: bool,
        slot: Mutex<Vec<u8>>,
    }
    impl wire::SegmentWriter for Writer {
        fn try_write(&self, _: &[u8], _: &[u8], _: &[u8]) -> io::Result<()> {
            panic!("aggregate submitted as a plain packet")
        }
        fn try_write_gso(&self, h: &[u8], a: &[u8], b: &[u8], mss: u16) -> io::Result<()> {
            assert_eq!(mss, 1200);
            if self.would_block {
                return Err(io::ErrorKind::WouldBlock.into());
            }
            *self.slot.lock().unwrap() = [h, a, b].concat();
            Ok(())
        }
    }
    let payload: Vec<u8> = (0..64001).map(|i| (i % 251) as u8).collect();
    for v6 in [true, false] {
        let k = Peer::new(v6).key;
        let mut standard = Output::default();
        standard.begin(k, 7, 91, ACK | FIN, 300);
        standard.data(k, &payload, &[], Some(1200));
        for would_block in [false, true] {
            let writer = Writer {
                would_block,
                slot: Mutex::default(),
            };
            let mut out = Output {
                writer: Some(&writer),
                ..Default::default()
            };
            for split in [1, 1200, 32767, payload.len()] {
                let (left, right) = payload.split_at(split);
                out.begin(k, 7, 91, ACK | FIN, 300);
                out.data(k, left, right, Some(1200));
                if would_block {
                    assert_eq!(out.gso, Some(1200));
                    assert_eq!(out.bytes, standard.bytes);
                    assert!(writer.slot.lock().unwrap().is_empty());
                } else {
                    assert!(out.gso.is_none() && out.bytes.is_empty());
                    assert_eq!(*writer.slot.lock().unwrap(), standard.bytes);
                }
            }
        }
    }
}

#[test]
fn directional_limits_are_independent_of_receive_window_scaling() {
    let c = Stack::new(Optimisation::Client);
    let s = Stack::new(Optimisation::Server);
    assert_eq!(c.settings.rx_limit, 512 * 1024);
    assert_eq!(
        c.settings.tx_limit,
        if cfg!(windows) {
            128 * 1024
        } else {
            512 * 1024
        }
    );
    assert_eq!(s.settings.rx_limit, 2 * 1024 * 1024);
    assert_eq!(s.settings.tx_limit, s.settings.rx_limit);
    for stack in [c, s] {
        let cfg = stack.settings;
        let mut b = Buffers::new(cfg.rx_limit, cfg.tx_limit, stack.budget.clone());
        b.tx.reserve(cfg.tx_limit).unwrap();
        b.tx.append(&vec![1; cfg.tx_limit]);
        let mut rx = Receive::new(0, cfg.scale);
        assert_eq!(usize::from(rx.advertise(&mut b)) << cfg.scale, cfg.rx_limit);
    }
}

#[test]
fn quic_upload_preserves_gaps_fin_and_window_after_short_writes() {
    use std::task::Poll;
    let mut p = Peer::new(false);
    let mut receive = Receive::new(0, 0);
    let budget = Arc::new(AtomicUsize::new(65536));
    let mut b = Buffers::new(32768, 32768, budget.clone());
    b.upload = Some(Box::new(upload::Upload::new(budget.clone())));
    let mut segment = |b: &mut Buffers, r: &mut Receive, seq: u32, flags: u8, data: &[u8]| {
        p.seq = seq;
        let pkt = p.packet(flags, data, &[]);
        let s = Segment::parse(Ip::parse(&pkt, false).unwrap(), &pkt, false).unwrap();
        assert!(r.acceptable(&s));
        r.accept(b, &s).unwrap();
    };
    assert_eq!(receive.advertise(&mut b), 32768);
    segment(&mut b, &mut receive, 0, ACK, &[0x42; 1460]);
    segment(&mut b, &mut receive, 1464, ACK | FIN, b"last");
    assert_eq!(b.readable, 1460);
    assert_eq!(b.ring_prefix(), 0);
    assert_eq!(receive.advertise(&mut b), 32768 - 1460);
    let result = b.upload.as_mut().unwrap().write(|chunk| {
        let first = chunk.split_to(1300);
        assert!(first.iter().all(|v| *v == 0x42));
        Poll::Ready(Ok(first.len()))
    });
    assert!(matches!(result, Poll::Ready(Ok(1300))));
    b.readable -= 1300;
    assert_eq!(receive.advertise(&mut b), 32768 - 160);
    // Filling the hole must not overwrite the already accepted end.
    segment(&mut b, &mut receive, 1460, ACK, b"nextBAD!");
    assert_eq!(receive.next, 1469);
    assert!(b.eof);
    assert_eq!(b.readable, 168);
    assert_eq!(b.ring_prefix(), 8);
    let result = b.upload.as_mut().unwrap().write(|chunk| {
        assert_eq!(&chunk[..], &[0x42; 160]);
        Poll::Ready(Ok(std::mem::take(chunk).len()))
    });
    assert!(matches!(result, Poll::Ready(Ok(160))));
    b.readable -= 160;
    assert_eq!(b.rx.slices(0, b.readable).0, b"nextlast");
    drop(b);
    assert_eq!(budget.load(Ordering::Relaxed), 65536);
}

#[test]
fn pressure_quic_blocks_do_not_pin_the_empty_receive_ring() {
    let budget = Arc::new(AtomicUsize::new(65536));
    let mut b = Buffers::new(65536, 65536, budget.clone());
    // Data arrived before the relay selected QUIC. The ring is empty
    // again but still holds its high water mark.
    b.rx.reserve(32768).unwrap();
    b.rx.append(&[1; 32768]);
    b.rx.discard(32768);
    b.upload = Some(Box::new(upload::Upload::new(budget.clone())));
    b.append_rx(&[2; 1460]).unwrap();
    assert_eq!(b.upload.as_ref().unwrap().len(), 1460);
    assert_eq!(budget.load(Ordering::Relaxed), 65536 - 16384);
    drop(b);
    assert_eq!(budget.load(Ordering::Relaxed), 65536);
}

#[tokio::test]
async fn pressure_quic_receive_closes_and_reopens_the_window_without_acking_a_gap() {
    for gap in [0, 7] {
        let mut p = Peer::new(gap != 0);
        p.tcp.budget = Arc::new(AtomicUsize::new(512));
        p.connect();
        let mut stream = p.stream.take().unwrap();
        stream.buffers.lock().unwrap().upload =
            Some(Box::new(upload::Upload::new(p.tcp.budget.clone())));
        p.send(ACK, &[1; 480]);
        let next = p.seq.wrapping_add(480);
        assert_eq!(wire::u32be(&p.take()[8..]), next);
        // The extra segment would double the ring. Leave both its bytes
        // and FIN unacknowledged, even across a sequence number wrap.
        p.seq = next.wrapping_add(gap);
        p.send(ACK | FIN, &[2; 96]);
        let stalled = p.take();
        assert_eq!(stalled[13], ACK);
        assert_eq!(wire::u32be(&stalled[8..]), next);
        assert_eq!(ip::u16be(&stalled[14..]), 0);
        let mut buf = [0; 480];
        stream.read_exact(&mut buf[..240]).await.unwrap();
        p.idle();
        stream.read_exact(&mut buf[240..]).await.unwrap();
        assert_eq!(buf, [1; 480]);
        let update = p.take();
        assert_eq!(wire::u32be(&update[8..]), next);
        assert_ne!(ip::u16be(&update[14..]), 0);
        p.seq = next;
        let retry = vec![2; gap as usize + 96];
        p.send(ACK | FIN, &retry);
        assert_eq!(wire::u32be(&p.take()[8..]), next.wrapping_add(gap + 97));
        let mut received = Vec::new();
        stream.read_to_end(&mut received).await.unwrap();
        assert_eq!(received, retry);
        assert_eq!(p.tcp.budget.load(Ordering::Relaxed), 512);
    }
}

#[tokio::test]
async fn pressure_empty_quic_stream_can_retry_when_a_neighbor_releases_space() {
    let mut p = Peer::new(false);
    p.tcp.budget = Arc::new(AtomicUsize::new(2048));
    p.connect();
    let mut other = Buffers::new(2048, 2048, p.tcp.budget.clone());
    other.tx.reserve(2048).unwrap();
    let mut stream = p.stream.take().unwrap();
    stream.buffers.lock().unwrap().upload =
        Some(Box::new(upload::Upload::new(p.tcp.budget.clone())));
    p.send(ACK, &[5; 1400]);
    let ack = p.take();
    assert_eq!(ack[13], ACK);
    assert_eq!(wire::u32be(&ack[8..]), p.seq);
    assert_ne!(ip::u16be(&ack[14..]), 0);
    assert_eq!(stream.buffers.lock().unwrap().readable, 0);
    drop(other);
    p.send(ACK | FIN, &[5; 1400]);
    let mut bytes = vec![];
    stream.read_to_end(&mut bytes).await.unwrap();
    assert_eq!(bytes, [5; 1400]);
    assert_eq!(p.tcp.budget.load(Ordering::Relaxed), 2048);
}

#[test]
fn pressure_partial_quic_write_preserves_the_unacknowledged_segment_and_fin() {
    use std::task::Poll;
    let mut peer = Peer::new(false);
    let mut rx = Receive::new(0, 0);
    let bytes = 16 * 1024;
    let budget = Arc::new(AtomicUsize::new(bytes));
    let mut b = Buffers::new(65535, 65535, budget.clone());
    b.upload = Some(Box::new(upload::Upload::new(budget.clone())));
    let mut receive = |rx: &mut Receive, b: &mut Buffers, flags: u8, data: &[u8]| {
        peer.seq = rx.next;
        let packet = peer.packet(flags, data, &[]);
        let seg = Segment::parse(Ip::parse(&packet, false).unwrap(), &packet, false).unwrap();
        rx.accept(b, &seg).unwrap();
    };
    receive(&mut rx, &mut b, ACK, &[3; 16384]);
    receive(&mut rx, &mut b, ACK | FIN, &[5; 1024]);
    assert_eq!(rx.next, bytes as u32);
    assert_eq!(rx.advertise(&mut b), 0);
    assert_eq!(b.notify_at, Some(0));
    assert!(!b.eof);
    for n in [500, bytes - 500] {
        let result = b.upload.as_mut().unwrap().write(|chunk| {
            assert!(chunk.split_to(n).iter().all(|&x| x == 3));
            Poll::Ready(Ok(n))
        });
        assert!(matches!(result, Poll::Ready(Ok(w)) if w == n));
        b.readable -= n;
        assert_eq!(rx.update_due(&b), b.readable == 0);
        assert_eq!(
            budget.load(Ordering::Relaxed),
            if b.readable == 0 { bytes } else { 0 }
        );
    }
    assert_eq!(rx.advertise(&mut b), 65535);
    receive(&mut rx, &mut b, ACK | FIN, &[5; 1024]);
    assert_eq!(rx.next, bytes as u32 + 1025);
    assert_eq!(b.readable, 1024);
    assert!(b.eof);
    drop(b);
    assert_eq!(budget.load(Ordering::Relaxed), bytes);
}

#[tokio::test]
async fn pressure_full_transmit_ring_keeps_the_tail_and_resumes_after_ack() {
    let mut p = Peer::new(false);
    p.tcp.budget = Arc::new(AtomicUsize::new(512));
    p.connect();
    let mut stream = p.stream.take().unwrap();
    stream.write_all(&[1; 400]).await.unwrap();
    assert_eq!(stream.write(&[2; 300]).await.unwrap(), 112);
    assert!(futures_util::poll!(std::pin::pin!(stream.write(&[2; 188]))).is_pending());
    let data = p.take();
    assert_eq!(&data[20..420], &[1; 400]);
    assert_eq!(&data[420..], &[2; 112]);
    p.ack = p.ack.wrapping_add(512);
    p.send(ACK, &[]);
    stream.write_all(&[2; 188]).await.unwrap();
    assert_eq!(&p.take()[20..], &[2; 188]);
    assert_eq!(p.tcp.budget.load(Ordering::Relaxed), 0);
    p.send(RST, &[]);
    assert_eq!(p.tcp.budget.load(Ordering::Relaxed), 512);
}

#[tokio::test]
async fn pressure_bulk_download_leaves_space_for_a_new_request_and_its_response() {
    let mut p = Peer::new(false);
    let total = 64 * 1024 * 1024;
    let headroom = 8 * 1024 * 1024;
    p.connect();
    let mut bulk = p.stream.take().unwrap();
    bulk.write_all(&vec![1; 65536]).await.unwrap();
    // Simulate other slow readers retaining the rest of the TX queues.
    let others = total - headroom - 65536;
    p.tcp.budget.fetch_sub(others, Ordering::Relaxed);
    assert!(futures_util::poll!(std::pin::pin!(bulk.write(&[9]))).is_pending());
    {
        let mut small = Buffers::new(8192, 8192, p.tcp.budget.clone());
        small.append_rx(b"GET").unwrap();
        small.tx.reserve(8192).unwrap();
        small.tx.append(b"ok");
        assert_eq!(small.rx.slices(0, 3).0, b"GET");
        assert_eq!(small.tx.slices(0, 2).0, b"ok");
    }
    let data = p.take();
    p.ack = p.ack.wrapping_add((data.len() - 20) as u32);
    p.send(ACK, &[]);
    // Acknowledged space can be reused even under the same pressure.
    assert_eq!(bulk.write(&[9]).await.unwrap(), 1);
    p.tcp.budget.fetch_add(others, Ordering::Relaxed);
    p.send(RST, &[]);
    assert_eq!(p.tcp.budget.load(Ordering::Relaxed), total);
}

#[tokio::test]
async fn pressure_download_waits_for_ack_instead_of_reading_into_an_empty_slice() {
    let mut p = Peer::new(true);
    p.tcp.budget = Arc::new(AtomicUsize::new(8192));
    p.connect();
    let stream = p.stream.take().unwrap();
    p.send(ACK | FIN, &[]);
    p.seq = p.seq.wrapping_add(1);
    assert_eq!(wire::u32be(&p.take()[8..]), p.seq);
    let (remote, mut server) = tokio::io::duplex(16384);
    let expected = (0..10063).map(|i| (i % 251) as u8).collect::<Vec<_>>();
    server.write_all(&expected).await.unwrap();
    server.shutdown().await.unwrap();
    let mut flow = std::pin::pin!(stream.relay(Box::new(remote), bytes::BytesMut::new()));
    assert!(futures_util::poll!(&mut flow).is_pending());
    let mut got = Vec::new();
    let mut complete = false;
    let mut fin = false;
    for _ in 0..24 {
        let seg = p.take();
        assert_eq!(seg[13] & RST, 0);
        assert_eq!(wire::u32be(&seg[4..]), p.ack);
        got.extend_from_slice(&seg[20..]);
        fin = seg[13] & FIN != 0;
        p.ack = p.ack.wrapping_add((seg.len() - 20) as u32 + u32::from(fin));
        p.send(ACK, &[]);
        if !complete && let std::task::Poll::Ready(result) = futures_util::poll!(&mut flow) {
            result.unwrap();
            complete = true;
        }
        if fin {
            break;
        }
    }
    assert!(fin && complete);
    assert_eq!(got, expected);
    assert_eq!(p.tcp.budget.load(Ordering::Relaxed), 8192);
}
