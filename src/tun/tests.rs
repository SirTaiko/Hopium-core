use super::tcp_limits;
use crate::config::Optimisation;
use hopium_netstack::{Incoming, Link, Output, Stack};
use std::time::{Duration, Instant};

#[test]
fn profiles_keep_the_original_tun_limits() {
    let client = tcp_limits(Optimisation::Client);
    assert_eq!(client.rx_limit, 512 * 1024);
    assert_eq!(
        client.tx_limit,
        if cfg!(windows) {
            128 * 1024
        } else {
            512 * 1024
        }
    );
    assert_eq!(
        (client.scale, client.flows, client.memory),
        (4, 4096, 64 * 1024 * 1024)
    );
    let server = tcp_limits(Optimisation::Server);
    assert_eq!(server.rx_limit, 2 * 1024 * 1024);
    assert_eq!(server.tx_limit, server.rx_limit);
    assert_eq!(
        (server.scale, server.flows, server.memory),
        (6, 16384, 256 * 1024 * 1024)
    );
}

#[tokio::test]
async fn vless_eof_drains_complete_udp_replies_to_tun() -> std::io::Result<()> {
    use crate::{Config, Engine, sniff::Captured, vless};
    use tokio::{io::AsyncWriteExt, net::TcpListener, sync::mpsc, time::timeout};

    let remote = TcpListener::bind("127.0.0.1:0").await?;
    let cfg = Config::builder()
        .outbound(
            "peer",
            crate::Outbound::vless(remote.local_addr()?, [1; 16]),
        )
        .build()
        .unwrap();
    let engine = Engine::start(cfg).await?;
    let (input, rx) = mpsc::channel(1);
    let (back, mut output) = mpsc::channel(32);
    let (ptb, _rx) = mpsc::channel(1);
    let src = "192.0.2.1:12001".parse().unwrap();
    let dst = "192.0.2.7:12002".parse().unwrap();
    let now = Instant::now();
    let link = Link::new(1500)?;
    let mut stack = Stack::new(&[], tcp_limits(Optimisation::Client), now)?;
    let mut wire = Output::default();
    stack
        .udp_sender()
        .send(src, dst, b"start", link, now, &mut wire)?;
    let Some(Incoming::Udp(datagram)) = stack.input(
        wire.packets().next().unwrap().bytes,
        link,
        now,
        &mut Output::default(),
    ) else {
        panic!("no UDP event");
    };
    let service = super::udp_flows(rx, back, ptb, &engine.shared, "test");
    let exchange = async {
        let packet = Captured::from(datagram);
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

use etherparse::{IpHeaders, PacketBuilder, PacketBuilderStep, TcpOptionElement, TcpSlice};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

fn packet(v6: bool) -> PacketBuilderStep<IpHeaders> {
    if v6 {
        PacketBuilder::ipv6([1; 16], [2; 16], 64)
    } else {
        PacketBuilder::ipv4([192, 0, 2, 1], [198, 51, 100, 2], 64)
    }
}

// Exercise the public L3 boundary, including the direction of the SYN+ACK.
fn accepted(v6: bool, link: Link, now: Instant) -> (Stack, hopium_netstack::Stream, u32) {
    let mut stack = Stack::new(&[], tcp_limits(Optimisation::Client), now).unwrap();
    let mut out = Output::default();
    let mut bytes = vec![];
    packet(v6)
        .tcp(12001, 443, 40, 65535)
        .syn()
        .options(&[
            TcpOptionElement::MaximumSegmentSize(1460),
            TcpOptionElement::WindowScale(4),
        ])
        .unwrap()
        .write(&mut bytes, &[])
        .unwrap();
    assert!(stack.input(&bytes, link, now, &mut out).is_none());
    let h = if v6 { 40 } else { 20 };
    let wire = out.packets().next().unwrap();
    let reply = TcpSlice::from_slice(&wire.bytes[h..]).unwrap();
    assert!(reply.ack() && reply.syn());
    assert_eq!(
        (reply.source_port(), reply.destination_port()),
        (443, 12001)
    );
    assert_eq!(reply.acknowledgment_number(), 41);
    let ack = reply.sequence_number().wrapping_add(1);
    bytes.clear();
    packet(v6)
        .tcp(12001, 443, 41, 65535)
        .ack(ack)
        .write(&mut bytes, &[])
        .unwrap();
    let Some(Incoming::Tcp {
        stream,
        source,
        destination,
    }) = stack.input(&bytes, link, now, &mut out)
    else {
        panic!("no stream after handshake");
    };
    assert_eq!((source.port(), destination.port()), (12001, 443));
    (stack, stream, ack)
}

#[tokio::test]
async fn direct_relay_handles_partial_writes_sniff_replay_and_simultaneous_half_close() {
    use crate::meter::{Counters, Meter};
    use std::sync::Arc;
    let now = Instant::now();
    let link = Link::new(1500).unwrap();
    let (mut stack, stream, ack) = accepted(true, link, now);
    let mut out = Output::default();
    let mut packet_bytes = vec![];
    packet(true)
        .tcp(12001, 443, 41, 65535)
        .ack(ack)
        .fin()
        .write(&mut packet_bytes, &[0x55; 150])
        .unwrap();
    stack.input(&packet_bytes, link, now, &mut out);
    let prefix = bytes::BytesMut::from(&[0x42; 127][..]);
    let (remote, mut server) = tokio::io::duplex(7);
    let remote_data: Vec<u8> = (0..1800).map(|i| (i % 247) as u8).collect();
    let totals = Arc::new(Counters::default());
    let session = Arc::new(Counters::default());
    let metered = Meter {
        stream: Box::new(remote),
        totals: totals.clone(),
        session: session.clone(),
    };
    let flow = super::relay::run(stream, Box::new(metered), prefix);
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
    while stack.poll(link, now, &mut out) {
        for frame in out.packets() {
            let seg = TcpSlice::from_slice(&frame.bytes[40..]).unwrap();
            fins += usize::from(seg.fin());
            recv.extend_from_slice(seg.payload());
        }
    }
    assert_eq!(recv, remote_data);
    assert_eq!(fins, 1);
    assert_eq!(totals.bytes(), (277, 1800));
    assert_eq!(totals.bytes(), session.bytes());
}

#[cfg(target_os = "linux")]
#[test]
fn gso_survives_translation_and_mtu_decrease() {
    for v6 in [false, true] {
        let now = Instant::now();
        let link = Link::new(1500).unwrap().with_tcp_gso(24);
        let (mut stack, mut stream, _) = accepted(v6, link, now);
        let reduced = Link::new(1400).unwrap().with_tcp_gso(24);
        let data = vec![0x5a; 4097];
        assert_eq!(stream.try_write(&data).unwrap(), data.len());
        let mut out = Output::default();
        assert!(stack.poll(reduced, now, &mut out));
        let frame = out.packets().next().unwrap();
        let mss = frame.gso.expect("negotiated TCP GSO");
        let hdr = super::gro::tcp_gso(!v6, mss);
        assert_eq!(hdr.hdr_len + hdr.gso_size, 1400);
        let mut payload = Vec::new();
        let mut packets = vec![vec![0; 1400]; 4];
        let mut sizes = [0; 4];
        let count = tun_rs::gso_split(
            &mut frame.bytes.to_vec(),
            hdr,
            &mut packets,
            &mut sizes,
            0,
            v6,
        )
        .unwrap();
        assert_eq!(count, 4);
        for (packet, len) in packets.iter().zip(sizes) {
            let h = if v6 { 40 } else { 20 };
            let tcp = TcpSlice::from_slice(&packet[h..len]).unwrap();
            let checksum = if v6 {
                tcp.calc_checksum_ipv6([2; 16], [1; 16]).unwrap()
            } else {
                tcp.calc_checksum_ipv4([198, 51, 100, 2], [192, 0, 2, 1])
                    .unwrap()
            };
            assert_eq!(checksum, tcp.checksum());
            payload.extend_from_slice(tcp.payload());
        }
        assert_eq!(payload, data);
    }
}

#[tokio::test]
async fn hy2_full_tun_output_offers_one_turn_without_waiting_for_capacity() {
    use crate::{config::OutboundKind, datagram::UdpQueueDrops};
    use std::{
        pin::pin,
        sync::atomic::{AtomicU64, Ordering},
    };
    let (tx, mut rx) = tokio::sync::mpsc::channel(256);
    let drops = AtomicU64::default();
    let mut stalled = false;
    for n in 0..32 {
        tx.try_send(n).unwrap();
    }
    let push = async |kind, v, stalled: &mut bool| {
        if super::offer_output_turn(kind) {
            UdpQueueDrops::yield_on_burst(&tx, 1200, 32, stalled).await;
        }
        if let Some(p) = UdpQueueDrops::reserve(&drops, &tx, 1200, 32) {
            p.send(v);
        }
    };
    let hy = Some(OutboundKind::Hysteria2);
    {
        let mut sending = pin!(push(hy, 32, &mut stalled));
        assert!(futures_util::poll!(&mut sending).is_pending());
        assert_eq!(rx.try_recv().unwrap(), 0);
        sending.await;
    }
    assert_eq!(drops.load(Ordering::Relaxed), 0);
    assert_eq!(rx.len(), 32);
    push(hy, 33, &mut stalled).await;
    assert!(stalled);
    assert!(futures_util::poll!(pin!(push(hy, 34, &mut stalled))).is_ready());
    assert_eq!(drops.load(Ordering::Relaxed), 2);
    for n in 1..=32 {
        assert_eq!(rx.try_recv().unwrap(), n);
    }
    assert!(super::offer_output_turn(Some(OutboundKind::Vless)));
    assert!(!super::offer_output_turn(Some(OutboundKind::Direct)));
    assert!(!super::offer_output_turn(None));
}
