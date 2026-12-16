use super::{
    fragments::{self, Reassembly},
    icmp::{Controls, UdpPaths},
    ip::{self, Ip},
};
use std::{
    net::{IpAddr, SocketAddr},
    sync::Mutex,
    time::{Duration, Instant},
};

fn endpoints(v6: bool) -> (SocketAddr, SocketAddr) {
    if v6 {
        (
            "[fd00::1]:12001".parse().unwrap(),
            "[fd00::7]:12002".parse().unwrap(),
        )
    } else {
        (
            "192.0.2.1:12001".parse().unwrap(),
            "192.0.2.7:12002".parse().unwrap(),
        )
    }
}

fn udp_packet(src: SocketAddr, dst: SocketAddr, data: &[u8]) -> Option<Vec<u8>> {
    let mut bytes = Vec::new();
    ip::write_udp_packet(&mut bytes, src, dst, data)?;
    Some(bytes)
}

#[tokio::test]
async fn vless_eof_drains_complete_udp_replies_to_tun() -> std::io::Result<()> {
    use crate::{Config, Engine, sniff::Captured, vless};
    use tokio::{io::AsyncWriteExt, net::TcpListener, sync::mpsc, time::timeout};

    let remote = TcpListener::bind("127.0.0.1:0").await?;
    let config = serde_json::json!({"outbounds":[{
        "type":"vless", "server":"127.0.0.1", "server_port":remote.local_addr()?.port(),
        "packet_encoding":"", "uuid":"01010101-0101-0101-0101-010101010101"
    }]});
    let engine = Engine::start(Config::parse(&config.to_string()).unwrap()).await?;
    let (input, rx) = mpsc::channel(1);
    let (back, mut output) = mpsc::channel(32);
    let (ptb, _rx) = mpsc::channel(1);
    let (src, dst) = endpoints(false);
    let service = super::udp_flows(rx, back, ptb, &engine.shared, "test");
    let exchange = async {
        let packet = Captured {
            packet: udp_packet(src, dst, b"start").unwrap().into(),
            offset: 28,
            can_fragment: true,
        };
        input.send((src, dst, packet)).await.unwrap();
        let (mut peer, _) = remote.accept().await?;
        vless::accept(&mut peer, &[[1; 16]]).await?;
        assert_eq!(vless::read_packet(&mut peer).await?, b"start");
        let mut batch = Vec::new();
        vless::respond(&mut batch).await?;
        for id in 0..7 {
            vless::write_packet(&mut batch, &[id; 160]).await?;
        }
        peer.write_all(&batch).await?;
        peer.shutdown().await?;
        for id in 0..7 {
            let (reply, from, to) = timeout(Duration::from_secs(2), output.recv())
                .await
                .unwrap_or_else(|_| panic!("only {id}/7 complete frames arrived"))
                .unwrap();
            assert_eq!((from, to), (dst, src));
            assert_eq!(reply, [id; 160].as_slice());
        }
        drop(input);
        Ok::<_, std::io::Error>(())
    };
    timeout(Duration::from_secs(5), async {
        tokio::try_join!(service, exchange)
    })
    .await??;
    engine.shutdown().await;
    Ok(())
}

#[test]
fn reused_udp_output_has_no_trailing_data_or_headers_from_previous_packets() {
    let mut buf = Vec::new();
    for (v6, len) in [(true, 65527), (false, 0), (true, 160), (false, 1152)] {
        let (s, d) = endpoints(v6);
        let payload = vec![len as u8; len];
        let before = buf.as_ptr();
        ip::write_udp_packet(&mut buf, s, d, &payload).unwrap();
        if len < 65527 {
            assert_eq!(buf.as_ptr(), before);
        }
        let ip = Ip::parse(&buf, false).unwrap();
        assert_eq!(ip.ports(&buf), Some((s, d)));
        assert_eq!(ip.header, if v6 { 40 } else { 20 });
        assert!(ip.udp_valid(&buf));
        assert_eq!(&buf[ip.header + 8..], payload);
    }
}

fn ingest(r: &mut Reassembly, wire: &[u8], now: Instant) -> Option<Vec<u8>> {
    r.push(wire, Ip::parse(wire, false)?, now)
}

#[test]
fn reverse_order_reassembly_at_ip_limits_and_empty_udp() {
    for v6 in [false, true] {
        let (s, d) = endpoints(v6);
        for size in [0, 30_123, if v6 { 65527 } else { 65507 }] {
            let payload = vec![42; size];
            let packet = udp_packet(s, d, &payload).unwrap();
            let meta = Ip::parse(&packet, false).unwrap();
            assert!(meta.udp_valid(&packet));
            assert!(udp_packet(s, d, &vec![0; if v6 { 65528 } else { 65508 }]).is_none());
            if size == 0 {
                continue;
            }
            let parts = fragments::split(&packet, 1280, 0xdead1234).unwrap();
            assert!(parts.iter().all(|p| p.len() <= 1280));
            let mut r = Reassembly::default();
            let parsed = parts
                .iter()
                .rev()
                .filter_map(|p| ingest(&mut r, p, Instant::now()))
                .collect::<Vec<_>>();
            assert_eq!(parsed.len(), 1);
            let assembled = &parsed[0];
            let meta = Ip::parse(assembled, false).unwrap();
            assert!(meta.fragment.is_none() && meta.udp_valid(assembled));
            assert_eq!(meta.ports(assembled), Some((s, d)));
            assert_eq!(&assembled[meta.header + 8..], payload);
        }
    }
}

#[test]
fn overlaps_poison_one_id_atomic_packets_bypass_that_state() {
    let (s, d) = endpoints(true);
    let whole = udp_packet(s, d, &[9; 5000]).unwrap();
    let fragments = fragments::split(&whole, 1280, 0x1234).unwrap();
    let now = Instant::now();
    let mut r = Reassembly::default();
    assert!(ingest(&mut r, &fragments[0], now).is_none());
    let mut overlap = fragments[1].clone();
    overlap[42..44].copy_from_slice(&9u16.to_be_bytes());
    assert!(ingest(&mut r, &overlap, now).is_none());
    for frag in &fragments {
        assert!(ingest(&mut r, frag, now).is_none());
    }
    let short = udp_packet(s, d, &[2]).unwrap();
    let mut atomic = short[..40].to_vec();
    atomic[6] = 44;
    atomic.extend_from_slice(&[17, 0, 0, 0, 0, 0, 0x12, 0x34]);
    atomic.extend_from_slice(&short[40..]);
    let len = atomic.len() - 40;
    atomic[4..6].copy_from_slice(&(len as u16).to_be_bytes());
    assert_eq!(ingest(&mut r, &atomic, now).unwrap(), short);
    assert!(r.expire(now + Duration::from_secs(60)).is_empty());
    assert_eq!(
        fragments
            .iter()
            .filter_map(|p| ingest(&mut r, p, now + Duration::from_secs(60)))
            .count(),
        1
    );
}

#[test]
fn bounded_queues_expire_from_first_fragment_without_refresh() {
    let (s, d) = endpoints(false);
    let pkt = udp_packet(s, d, &[1; 3000]).unwrap();
    let now = Instant::now();
    let mut r = Reassembly::default();
    for id in 0..80 {
        let f = fragments::split(&pkt, 1280, id).unwrap();
        assert!(ingest(&mut r, &f[0], now).is_none());
        assert!(ingest(&mut r, &f[1], now + Duration::from_secs(58)).is_none());
    }
    assert!(r.expire(now + Duration::from_secs(59)).is_empty());
    let quotes = r.expire(now + Duration::from_secs(60));
    assert_eq!(quotes.len(), 64);
    let mut ctl = Controls::new(&[
        "192.0.2.11/30".parse().unwrap(),
        "198.18.30.1/30".parse().unwrap(),
    ]);
    let msg = ctl.error(&quotes[0], None, now).unwrap();
    let meta = Ip::parse(&msg, false).unwrap();
    assert_eq!(meta.dst, s.ip());
    assert_eq!(&msg[meta.header..meta.header + 2], &[11, 1]);
    assert_eq!(ip::checksum(&msg[meta.header..]), 0);
}

#[test]
fn validates_copied_v4_options_and_v6_extension_chain() {
    for v6 in [false, true] {
        let (s, d) = endpoints(v6);
        let mut b = udp_packet(s, d, &[3; 4000]).unwrap();
        if v6 {
            b.splice(40..40, [17, 0, 1, 4, 0, 0, 0, 0]);
            b[6] = 0;
            let len = b.len() - 40;
            b[4..6].copy_from_slice(&(len as u16).to_be_bytes());
        } else {
            // Router Alert (copy) and NOP padding (not copied).
            b.splice(20..20, [148, 4, 0, 0, 1, 1, 1, 0]);
            b[0] = 0x47;
            ip::finish_v4(&mut b);
        }
        let parts = fragments::split(&b, 1400, 7).unwrap();
        let mut r = Reassembly::default();
        let got = parts
            .iter()
            .rev()
            .find_map(|p| ingest(&mut r, p, Instant::now()))
            .unwrap();
        let meta = Ip::parse(&got, false).unwrap();
        assert_eq!(meta.header, if v6 { 48 } else { 28 });
        assert!(meta.udp_valid(&got));
    }
}

fn ptb(src: IpAddr, dst: IpAddr, mtu: u32, quote: &[u8]) -> Vec<u8> {
    let proto = if src.is_ipv4() { 1 } else { 58 };
    let mut body = if src.is_ipv4() {
        vec![3, 4, 0, 0]
    } else {
        vec![2, 0, 0, 0]
    };
    body.extend_from_slice(&mtu.to_be_bytes());
    body.extend_from_slice(quote);
    let sum = if src.is_ipv4() {
        ip::checksum(&body)
    } else {
        ip::transport_sum(src, dst, proto, &body)
    };
    body[2..4].copy_from_slice(&sum.to_be_bytes());
    ip::base_packet(src, dst, proto, &body)
}

#[test]
fn udp_ptb_admits_only_recent_matching_wire_quote_and_valid_mtu() {
    let (s, d) = endpoints(true);
    let data = udp_packet(s, d, &[4; 5000]).unwrap();
    let p = Mutex::new(UdpPaths::default());
    let now = Instant::now();
    let mut c = Controls::new(&["fd00::1/126".parse().unwrap()]);
    assert_eq!(
        p.lock().unwrap().sending((s, d), &data, 1500, 77, now),
        1500
    );
    let frames = fragments::split(&data, 1500, 77).unwrap();
    let notify = |ctl: &mut Controls, q: &[u8], mtu: u32, t: Instant| {
        let b = ptb("fd00::99".parse().unwrap(), s.ip(), mtu, q);
        ctl.incoming(&b, Ip::parse(&b, false).unwrap(), None, &p, t);
    };
    notify(&mut c, &frames[0][..56], 900, now);
    let mut wrong = frames[0][..56].to_vec();
    wrong[47] ^= 0xff;
    notify(&mut c, &wrong, 1280, now);
    assert_eq!(
        p.lock().unwrap().sending((s, d), &data, 1500, 78, now),
        1500
    );
    notify(&mut c, &frames[0][..56], 1280, now);
    assert_eq!(
        p.lock().unwrap().sending((s, d), &data, 1500, 79, now),
        1280
    );
    let stale = now + Duration::from_secs(601);
    notify(&mut c, &frames[0][..56], 1280, stale);
    assert_eq!(
        p.lock().unwrap().sending((s, d), &data, 1500, 80, stale),
        1500
    );
}
