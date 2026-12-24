use super::*;
use tokio::io::{AsyncReadExt, AsyncWriteExt, duplex};

const ID: [u8; 16] = [0x42; 16];

fn record(kind: u8, payload: &[u8]) -> Vec<u8> {
    let mut v = vec![kind, 3, 3];
    v.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    v.extend_from_slice(payload);
    v
}

fn hello(client: bool, version: u8, suite: u8) -> Vec<u8> {
    let mut body = vec![3, 3];
    body.extend_from_slice(&[0x33; 32]);
    body.push(0);
    if client {
        body.extend_from_slice(&[0, 2, 0x13, suite, 1, 0, 0, 7, 0, 43, 0, 3, 2, 3, version]);
    } else {
        body.extend_from_slice(&[0x13, suite, 0, 0, 6, 0, 43, 0, 2, 3, version]);
    }
    let mut msg = vec![if client { 1 } else { 2 }, 0, 0, body.len() as u8];
    msg.extend_from_slice(&body);
    record(22, &msg)
}

fn frame(first: bool, mode: Mode, data: &[u8], pad: u16) -> Vec<u8> {
    let mut buf = Vec::new();
    if first {
        buf.extend_from_slice(&ID)
    }
    buf.push(mode as u8);
    buf.extend_from_slice(&(data.len() as u16).to_be_bytes());
    buf.extend_from_slice(&pad.to_be_bytes());
    buf.extend_from_slice(data);
    buf.resize(buf.len() + usize::from(pad), 0xee);
    buf
}

#[test]
fn headers_are_wire_compatible_with_vision_and_mux() {
    let mut prefix = vec![0];
    prefix.extend_from_slice(&ID);
    prefix.extend_from_slice(b"\x12\x0a\x10xtls-rprx-vision");
    let mut udp = prefix.clone();
    udp.push(3);
    assert_eq!(
        super::super::vision_request(&ID, Command::Udp, "example.test", 443).unwrap(),
        udp
    );
    prefix.extend_from_slice(&[1, 1, 187, 1, 192, 0, 2, 4]);
    assert_eq!(
        super::super::vision_request(&ID, Command::Tcp, "192.0.2.4", 443).unwrap(),
        prefix
    );
    assert!(super::super::vision_request(&ID, Command::Tcp, "bad domain", 443).is_err());
}

#[tokio::test]
async fn read_across_every_header_byte_and_through_half_close() {
    for mode in [Mode::Direct, Mode::Tls] {
        let (carrier, mut peer) = duplex(1);
        let mut client = Vision::client(Box::new(carrier), ID, Command::Tcp);
        let mut wire = vec![0, 255];
        wire.extend_from_slice(&[0x71; 255]);
        wire.extend_from_slice(&frame(true, Mode::Padded, b"abc", 258));
        for _ in 0..24 {
            wire.extend_from_slice(&frame(false, Mode::Padded, &[], 0))
        }
        wire.extend_from_slice(&frame(false, mode, b"0123456789", 18));
        wire.extend_from_slice(b"trailing-data");
        let sender = async {
            peer.write_all(&wire).await.unwrap();
            peer.shutdown().await.unwrap();
            let mut answer = Vec::new();
            peer.read_to_end(&mut answer).await.unwrap();
            assert_eq!(answer[..16], ID);
            assert_eq!(&answer[21..24], b"ack");
        };
        let receiver = async {
            let mut actual = Vec::new();
            let mut b = [0; 2];
            while let n @ 1..=2 = client.read(&mut b).await.unwrap() {
                actual.extend_from_slice(&b[..n]);
            }
            assert_eq!(actual, b"abc0123456789trailing-data");
            assert_eq!(client.rx.mode, mode);
            assert_eq!(client.rx.frame.capacity(), 0);
            client.write_all(b"ack").await.unwrap();
            client.shutdown().await.unwrap();
        };
        tokio::time::timeout(std::time::Duration::from_secs(2), async {
            tokio::join!(sender, receiver)
        })
        .await
        .unwrap();
    }
}

#[tokio::test]
async fn short_writes_preserve_exactly_one_prefix_and_no_duplicate_bytes() {
    for capacity in [1, 2, 5, 16, 17, 256, 16384] {
        let (carrier, peer) = duplex(capacity);
        let mut client = Vision::client(Box::new(carrier), ID, Command::Udp);
        let mut server = Vision::server(Box::new(peer), ID, Command::Udp);
        let data: Vec<_> = (0..40000).map(|i| (i % 251) as u8).collect();
        let write = async {
            for chunk in data.chunks(1400) {
                client.write_all(chunk).await.unwrap();
            }
            client.shutdown().await.unwrap();
            assert_eq!(client.tx.mode, Mode::Tls);
        };
        let read = async {
            let mut out = Vec::new();
            server.read_to_end(&mut out).await.unwrap();
            assert_eq!(out, data);
            assert_eq!(server.rx.mode, Mode::Tls);
        };
        tokio::join!(write, read);
    }
}

#[tokio::test]
async fn invalid_truncated_and_unprefixed_frames_are_distinguished() {
    let valid = frame(true, Mode::Direct, b"abc", 7);
    for n in 1..valid.len() {
        let (carrier, mut peer) = duplex(64);
        peer.write_all(&valid[..n]).await.unwrap();
        peer.shutdown().await.unwrap();
        let mut server = Vision::server(Box::new(carrier), ID, Command::Tcp);
        let mut bytes = Vec::new();
        assert_eq!(
            server.read_to_end(&mut bytes).await.unwrap_err().kind(),
            io::ErrorKind::UnexpectedEof
        );
        assert!(bytes.is_empty());
    }
    let (carrier, mut peer) = duplex(64);
    peer.write_all(&frame(false, Mode::Padded, b"xyz", 0))
        .await
        .unwrap();
    peer.write_all(&[42, 0, 0, 0, 0]).await.unwrap();
    let mut server = Vision::server(Box::new(carrier), ID, Command::Tcp);
    let mut data = [0; 3];
    server.read_exact(&mut data).await.unwrap();
    assert_eq!(&data, b"xyz");
    assert_eq!(
        server.read(&mut data).await.unwrap_err().kind(),
        io::ErrorKind::InvalidData
    );
}

#[test]
fn peer_end_is_effective_until_direct_command_is_committed() {
    for sent in 0..=23 {
        let mut writer = Writer::default();
        writer.prepare(&ID, Mode::Direct, b"test", false).unwrap();
        let mut expected = writer.pending.clone();
        writer.sent = sent;
        writer.peer_end();
        if sent <= 16 {
            expected[16] = Mode::Tls as u8;
        }
        assert_eq!(writer.pending, expected);
        assert_eq!(writer.mode == Mode::Direct, sent > 16);
    }
    let mut tx = Writer::default();
    tx.prepare(&ID, Mode::Direct, b"test", false).unwrap();
    tx.pending.clear();
    tx.peer_end();
    assert_eq!(tx.mode, Mode::Direct);
}

#[test]
fn tls13_records_split_at_every_byte_switch_only_after_the_first_complete_ciphertext() {
    for client in [true, false] {
        let ch = hello(true, 4, 1);
        let sh = hello(false, 4, 1);
        let (tx, rx) = if client { (&ch, &sh) } else { (&sh, &ch) };
        for split in 1..tx.len() {
            let mut inspect = tls::Inspect::default();
            for byte in rx.chunks(1) {
                assert!(inspect.incoming(byte, client))
            }
            assert_eq!(inspect.outgoing(&tx[..split], client), Ok((split, false)));
            assert_eq!(
                inspect.outgoing(&tx[split..], client),
                Ok((tx.len() - split, false))
            );
            let app = record(23, &[0x42; 23]);
            let more = [app.as_slice(), &[23, 3, 3]].concat();
            assert_eq!(inspect.outgoing(&more, client), Ok((app.len(), true)));
        }
        let mut inspect = tls::Inspect::default();
        assert!(inspect.incoming(rx, client));
        inspect.outgoing(tx, client).unwrap();
        let app = record(23, &[0; 17]);
        for (i, byte) in app.chunks(1).enumerate() {
            assert_eq!(inspect.outgoing(byte, client), Ok((1, i == app.len() - 1)));
        }
    }
}

#[test]
fn failed_version_and_suite_detection_stays_encrypted() {
    for mut server in [
        hello(false, 3, 1),
        hello(false, 4, 5),
        hello(false, 4, 0xff),
    ] {
        // A marker inside ServerHello.random is not an extension.
        server[11..17].copy_from_slice(&[0, 43, 0, 2, 3, 4]);
        let mut inspect = tls::Inspect::default();
        inspect.outgoing(&hello(true, 4, 1), true).unwrap();
        assert!(!inspect.incoming(&server, true));
    }
    for bytes in [
        record(23, &[1; 16]),
        vec![23, 3, 3, 0xff, 0xff],
        b"plain text".to_vec(),
    ] {
        let mut inspect = tls::Inspect::default();
        inspect.outgoing(&hello(true, 4, 1), true).unwrap();
        assert!(inspect.incoming(&hello(false, 4, 1), true));
        assert!(inspect.outgoing(&bytes, true).is_err());
    }
}

#[tokio::test]
async fn read_end_during_a_pending_write_before_and_after_the_command() {
    for capacity in [1, 15, 16, 17, 18] {
        let (carrier, mut wire) = duplex(capacity);
        let mut v = Vision::client(Box::new(carrier), ID, Command::Tcp);
        v.tx.prepare(&ID, Mode::Direct, b"encrypted", false)
            .unwrap();
        let mut expected = v.tx.pending.clone();
        let mut cx = Context::from_waker(std::task::Waker::noop());
        assert!(Pin::new(&mut v).poll_flush(&mut cx).is_pending());
        assert_eq!(v.tx.sent, capacity);
        if capacity <= 16 {
            expected[16] = Mode::Tls as u8
        }
        let local = async {
            let mut answer = [0; 2];
            v.read_exact(&mut answer).await.unwrap();
            assert_eq!(answer, *b"ok");
            v.flush().await.unwrap();
            v.shutdown().await.unwrap();
        };
        let peer = async {
            wire.write_all(&[0, 0]).await.unwrap();
            wire.write_all(&frame(true, Mode::Tls, b"ok", 0))
                .await
                .unwrap();
            let mut data = Vec::new();
            wire.read_to_end(&mut data).await.unwrap();
            assert_eq!(data, expected);
        };
        tokio::time::timeout(std::time::Duration::from_secs(2), async {
            tokio::join!(local, peer)
        })
        .await
        .unwrap();
        assert_eq!(v.tx.mode == Mode::Direct, capacity > 16);
    }
}

#[tokio::test]
async fn bidirectional_direct_requires_both_hellos_and_preserves_coalesced_records() {
    let (a, mut b) = duplex(16);
    b.write_all(&[0, 0]).await.unwrap();
    let mut c = Vision::client(Box::new(a), ID, Command::Tcp);
    let mut s = Vision::server(Box::new(b), ID, Command::Tcp);
    let ch = hello(true, 4, 2);
    let sh = hello(false, 4, 2);
    let a = record(23, &[4; 63]);
    let b = record(23, &[1; 177]);
    let data = [a.as_slice(), b.as_slice()].concat();
    let down = [sh.as_slice(), &record(20, &[1]), &data].concat();
    let client = async {
        c.write_all(&ch).await.unwrap();
        c.flush().await.unwrap();
        assert_eq!(c.tx.mode, Mode::Padded);
        let mut bytes = vec![0; down.len()];
        c.read_exact(&mut bytes).await.unwrap();
        assert_eq!(bytes, down);
        assert_eq!(c.rx.mode, Mode::Direct);
        c.write_all(&data).await.unwrap();
        c.shutdown().await.unwrap();
        assert_eq!(c.tx.mode, Mode::Direct);
    };
    let server = async {
        let mut bytes = vec![0; ch.len()];
        s.read_exact(&mut bytes).await.unwrap();
        assert_eq!(bytes, ch);
        s.write_all(&down).await.unwrap();
        s.flush().await.unwrap();
        assert_eq!(s.tx.mode, Mode::Direct);
        let mut bytes = Vec::new();
        s.read_to_end(&mut bytes).await.unwrap();
        assert_eq!(bytes, data);
        assert_eq!(s.rx.mode, Mode::Direct);
    };
    tokio::time::timeout(std::time::Duration::from_secs(2), async {
        tokio::join!(client, server)
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn unsupported_and_incomplete_vless_responses_fail_before_vision() {
    for (bytes, kind) in [
        (&[1, 0][..], io::ErrorKind::InvalidData),
        (&[0][..], io::ErrorKind::UnexpectedEof),
        (&[0, 2, 4][..], io::ErrorKind::UnexpectedEof),
    ] {
        let (c, mut p) = duplex(8);
        p.write_all(bytes).await.unwrap();
        p.shutdown().await.unwrap();
        let mut v = Vision::client(Box::new(c), ID, Command::Tcp);
        assert_eq!(v.read_u8().await.unwrap_err().kind(), kind);
    }
}

// Exercise the real frame counter, including backpressure below Vision.
#[tokio::test]
async fn first_ciphertext_actual_wire_matrix() {
    for client in [true, false] {
        for (chunk, split, exact) in [
            (128, 0, 0),
            (256, 0, 0),
            (512, 0, 0),
            (1024, 0, 0),
            (16384, 0, 0),
            (512, 2, 0),
            (0, 0, 62),
            (0, 0, 63),
            (0, 0, 64),
            (0, 0, 65),
        ] {
            let (io, mut peer) = duplex(43);
            let mut v = Vision::new(Box::new(io), ID, Command::Tcp, client);
            let a = hello(client, 4, 1);
            let b = hello(!client, 4, 1);
            let app = record(23, &(0..16401).map(|k| (k % 251) as u8).collect::<Vec<_>>());
            assert_eq!(app.len(), 16406);
            let more = record(23, &[7; 29]);
            let mut cuts = vec![];
            if exact > 0 {
                for k in 1..exact {
                    cuts.push(k * app.len() / (exact - 1));
                }
            } else {
                if split > 0 {
                    cuts.push(split);
                }
                cuts.extend((split + chunk..app.len()).step_by(chunk));
                cuts.push(app.len());
            }
            let expected = if cuts.len() > 63 {
                Mode::Tls
            } else {
                Mode::Direct
            };
            let switch = cuts[cuts.len().min(63) - 1];
            let sender = async {
                v.write_all(&a).await.unwrap();
                v.flush().await.unwrap();
                let mut inc = vec![0; b.len()];
                v.read_exact(&mut inc).await.unwrap();
                assert_eq!(inc, b);
                let joined = [app.as_slice(), more.as_slice()].concat();
                let mut at = 0;
                for (i, &end) in cuts.iter().enumerate() {
                    let last = end == app.len();
                    let n = v
                        .write(&joined[at..if last { joined.len() } else { end }])
                        .await
                        .unwrap();
                    if i < 63 {
                        assert_eq!(at + n, end);
                    }
                    at += n;
                    if end < switch {
                        assert_eq!(v.tx.mode, Mode::Padded);
                    }
                    if end >= switch {
                        assert_eq!(v.tx.mode, expected);
                    }
                }
                v.write_all(&joined[at..]).await.unwrap();
                v.shutdown().await.unwrap();
                assert_eq!(v.tx.frames as usize, 1 + cuts.len().min(63));
                assert_eq!(v.tx.sent, 0);
            };
            let receiver = async {
                let mut prefix = [0; 16];
                peer.read_exact(&mut prefix).await.unwrap();
                assert_eq!(prefix, ID);
                let mut wire = Vec::new();
                let mut frames = 0;
                loop {
                    let mut h = [0; 5];
                    peer.read_exact(&mut h).await.unwrap();
                    let n = u16::from_be_bytes([h[1], h[2]]) as usize;
                    let pad = u16::from_be_bytes([h[3], h[4]]) as usize;
                    let mut chunk = vec![0; n + pad];
                    peer.read_exact(&mut chunk).await.unwrap();
                    frames += 1;
                    wire.extend_from_slice(&chunk[..n]);
                    if frames == 1 {
                        assert_eq!(wire, a);
                        if client {
                            peer.write_all(&[0, 0]).await.unwrap();
                        }
                        peer.write_all(&frame(true, Mode::Padded, &b, 0))
                            .await
                            .unwrap();
                    }
                    if h[0] != 0 {
                        assert_eq!(h[0], expected as u8);
                        assert_eq!(wire.len(), a.len() + switch);
                        break;
                    }
                }
                peer.read_to_end(&mut wire).await.unwrap();
                assert_eq!(
                    wire,
                    [a.as_slice(), app.as_slice(), more.as_slice()].concat()
                );
                assert_eq!(frames, 1 + cuts.len().min(63));
            };
            tokio::time::timeout(std::time::Duration::from_secs(2), async {
                tokio::join!(sender, receiver)
            })
            .await
            .unwrap();
        }
    }
}

#[tokio::test]
async fn negotiated_direct_pending_peer_end_wire() {
    for client in [false, true] {
        for visible in [0, 1, 2] {
            let (io, mut peer) = duplex(2048);
            let mut v = Vision::new(Box::new(io), ID, Command::Tcp, client);
            let local = hello(client, 4, 1);
            let remote = hello(!client, 4, 1);
            v.write_all(&local).await.unwrap();
            v.flush().await.unwrap();
            let mut head = [0; 21];
            peer.read_exact(&mut head).await.unwrap();
            assert_eq!(&head[..16], &ID);
            assert_eq!(head[16], 0);
            let mut body = vec![0; local.len() + u16::from_be_bytes([head[19], head[20]]) as usize];
            peer.read_exact(&mut body).await.unwrap();
            assert_eq!(&body[..local.len()], &local);
            if client {
                peer.write_all(&[0, 0]).await.unwrap();
            }
            peer.write_all(&frame(true, Mode::Padded, &remote, 0))
                .await
                .unwrap();
            let mut received = vec![0; remote.len()];
            v.read_exact(&mut received).await.unwrap();
            assert_eq!(received, remote);
            // Leave exactly zero, one or two bytes writable below the next frame.
            let filler = vec![0x55; 2048 - visible];
            v.stream.write_all(&filler).await.unwrap();
            let application = record(23, &[9; 79]);
            assert_eq!(v.write(&application).await.unwrap(), application.len());
            assert_eq!(v.tx.mode, Mode::Direct);
            assert_eq!(v.tx.sent, visible);
            peer.write_all(&frame(false, Mode::Tls, b"end", 0))
                .await
                .unwrap();
            let mut end = [0; 3];
            v.read_exact(&mut end).await.unwrap();
            assert_eq!(&end, b"end");
            let mode = if visible == 0 {
                Mode::Tls
            } else {
                Mode::Direct
            };
            assert_eq!(v.tx.mode, mode);
            let mut discard = vec![0; filler.len()];
            peer.read_exact(&mut discard).await.unwrap();
            assert_eq!(discard, filler);
            v.shutdown().await.unwrap();
            let mut wire = Vec::new();
            peer.read_to_end(&mut wire).await.unwrap();
            assert_eq!(wire[0], mode as u8);
            assert_eq!(&wire[5..5 + application.len()], &application);
            assert_eq!(
                wire.len(),
                5 + application.len() + u16::from_be_bytes([wire[3], wire[4]]) as usize
            );
        }
    }
}
