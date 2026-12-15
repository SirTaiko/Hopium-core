//! Exercise the actual shaped-rustls record reader used by REALITY. No network.
use rustls::{
    ClientConfig, ClientConnection, Connection, RootCertStore, ServerConfig, ServerConnection,
    crypto::ring, pki_types::PrivatePkcs8KeyDer, version::TLS13,
};
use std::io::{self, Read, Write};
use std::sync::Arc;

const RECORD: usize = 16384;
const BATCH: usize = 7 * (RECORD + 22);

fn flush(tls: &mut Connection) -> Vec<u8> {
    let mut wire = Vec::new();
    while tls.wants_write() {
        assert_ne!(tls.write_tls(&mut wire).unwrap(), 0);
    }
    wire
}

fn pair() -> (Connection, Connection) {
    let key = rcgen::KeyPair::generate().unwrap();
    let cert = rcgen::CertificateParams::new(vec!["localhost".to_owned()])
        .unwrap()
        .self_signed(&key)
        .unwrap();
    let mut roots = RootCertStore::empty();
    roots.add(cert.der().clone()).unwrap();
    let client = ClientConfig::builder_with_provider(Arc::new(ring::default_provider()))
        .with_protocol_versions(&[&TLS13])
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    let server = ServerConfig::builder_with_provider(Arc::new(ring::default_provider()))
        .with_protocol_versions(&[&TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![cert.der().clone()],
            PrivatePkcs8KeyDer::from(key.serialize_der()).into(),
        )
        .unwrap();
    let mut client = Connection::Client(
        ClientConnection::new(Arc::new(client), "localhost".try_into().unwrap()).unwrap(),
    );
    let mut server = Connection::Server(ServerConnection::new(Arc::new(server)).unwrap());
    server.set_buffer_limit(None);
    fn transfer(src: &mut Connection, dst: &mut Connection) {
        let bytes = flush(src);
        let mut reader = bytes.as_slice();
        while !reader.is_empty() {
            assert_ne!(dst.read_tls(&mut reader).unwrap(), 0);
            dst.process_new_packets().unwrap();
        }
    }
    for _ in 0..10 {
        transfer(&mut client, &mut server);
        transfer(&mut server, &mut client);
        if !server.is_handshaking()
            && !client.is_handshaking()
            && !client.wants_write()
            && !server.wants_write()
        {
            return (client, server);
        }
    }
    panic!("TLS handshake stalled");
}

fn send(server: &mut Connection, data: &[u8]) -> Vec<u8> {
    server.writer().write_all(data).unwrap();
    flush(server)
}

fn drain(client: &mut Connection, out: &mut Vec<u8>) {
    let mut block = [0; 3011];
    loop {
        match client.reader().read(&mut block) {
            Ok(0) => break,
            Ok(n) => out.extend_from_slice(&block[..n]),
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
            Err(e) => panic!("read failed: {e}"),
        }
    }
}

#[test]
fn batches_preserve_partial_headers_bodies_key_updates_and_eof() {
    let (mut client, mut server) = pair();
    let input: Vec<_> = (0..RECORD * 15 + 17).map(|i| (i % 251) as u8).collect();
    let mut wire = send(&mut server, &input[..RECORD * 8 + 23]);
    server.refresh_traffic_keys().unwrap();
    wire.extend(send(&mut server, &input[RECORD * 8 + 23..]));
    server.send_close_notify();
    wire.extend(flush(&mut server));
    let mut output = Vec::new();
    let mut pending = wire.as_slice();
    for size in [1, 3, BATCH, 308, 123, BATCH, 7, BATCH, BATCH, BATCH] {
        let n = rustls::with_reality_batch(|| {
            client.read_tls(&mut &pending[..size.min(pending.len())])
        })
        .unwrap();
        assert_ne!(n, 0);
        if output.is_empty() && size == BATCH {
            assert_eq!(n, BATCH - 4);
        }
        pending = &pending[n..];
        client.process_new_packets().unwrap();
        drain(&mut client, &mut output);
        if pending.is_empty() {
            break;
        }
    }
    assert!(pending.is_empty());
    assert_eq!(output, input);
    assert_eq!(client.reader().read(&mut [0]).unwrap(), 0);
}

#[test]
fn large_read_does_not_change_authentication_or_record_limits() {
    for oversized in [false, true] {
        let (mut client, mut server) = pair();
        let mut wire = send(&mut server, &vec![1; RECORD * 3]);
        if oversized {
            wire[3..5].copy_from_slice(&u16::MAX.to_be_bytes());
        } else {
            wire[100] ^= 1;
        }
        assert_eq!(
            rustls::with_reality_batch(|| client.read_tls(&mut &wire[..])).unwrap(),
            wire.len()
        );
        assert!(client.process_new_packets().is_err());
        assert!(client.reader().read(&mut [0]).is_err());
    }
}

#[test]
fn closing_alert_discards_trailing_records_and_normal_reads_stay_bounded() {
    let (mut client, mut server) = pair();
    let mut wire = send(&mut server, b"hello");
    server.send_close_notify();
    wire.extend(flush(&mut server));
    wire.extend_from_slice(&[23, 3, 3, 0xff, 0xff]);
    assert_eq!(
        rustls::with_reality_batch(|| client.read_tls(&mut &wire[..])).unwrap(),
        wire.len()
    );
    client.process_new_packets().unwrap();
    let mut out = Vec::new();
    client.reader().read_to_end(&mut out).unwrap();
    assert_eq!(out, b"hello");
    let (mut normal, mut peer) = pair();
    let bytes = send(&mut peer, &vec![0; RECORD * 8]);
    assert!(normal.read_tls(&mut &bytes[..]).unwrap() <= 18437);
}

#[test]
fn ready_records_retain_the_read_buffer_even_with_a_partial_tail() {
    struct Tap<'a> {
        input: &'a [u8],
        range: std::ops::Range<usize>,
    }

    impl Read for Tap<'_> {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            let n = self.input.read(buf)?;
            let start = buf.as_ptr() as usize;
            self.range = start..start + n;
            Ok(n)
        }
    }

    let (mut client, mut server) = pair();
    let data: Vec<_> = (0..BATCH).map(|i| (i % 239) as u8).collect();
    let wire = send(&mut server, &data);
    let mut tap = Tap {
        input: &wire[..RECORD * 3],
        range: 0..0,
    };
    rustls::with_reality_batch(|| client.read_tls(&mut tap)).unwrap();
    let state = client.process_new_packets().unwrap();
    let mut left = state.plaintext_bytes_to_read();
    assert!(left >= RECORD * 2);
    let mut got = Vec::new();
    while left > 0 {
        let chunk = client.reader().into_first_chunk().unwrap();
        assert!(tap.range.contains(&(chunk.as_ptr() as usize)));
        let n = chunk.len().min(1307);
        got.extend_from_slice(&chunk[..n]);
        io::BufRead::consume(&mut client.reader(), n);
        left -= n;
    }
    let mut rest = &wire[RECORD * 3..];
    while !rest.is_empty() {
        rustls::with_reality_batch(|| client.read_tls(&mut rest)).unwrap();
        client.process_new_packets().unwrap();
        drain(&mut client, &mut got);
    }
    assert_eq!(got, data);
}

#[test]
fn short_records_beyond_the_batch_capacity_stay_in_order() {
    let (mut client, mut server) = pair();
    let mut wire = Vec::new();
    let mut data = Vec::new();
    for i in 0..96 {
        let part = vec![i; 300 + i as usize];
        data.extend_from_slice(&part);
        wire.extend(send(&mut server, &part));
    }
    let mut input = wire.as_slice();
    rustls::with_reality_batch(|| client.read_tls(&mut input)).unwrap();
    assert!(input.is_empty());
    assert_eq!(
        client
            .process_new_packets()
            .unwrap()
            .plaintext_bytes_to_read(),
        data.len()
    );
    let mut received = Vec::new();
    drain(&mut client, &mut received);
    assert_eq!(received, data);
}

#[test]
fn reading_more_records_while_an_earlier_one_is_partly_consumed_keeps_order() {
    let (mut client, mut server) = pair();
    let first = vec![5; RECORD * 2];
    let more = vec![8; RECORD * 4];
    let wire = send(&mut server, &first);
    rustls::with_reality_batch(|| client.read_tls(&mut &wire[..])).unwrap();
    client.process_new_packets().unwrap();
    let mut part = vec![0; RECORD + 3];
    client.reader().read_exact(&mut part).unwrap();
    let wire = send(&mut server, &more);
    rustls::with_reality_batch(|| client.read_tls(&mut &wire[..])).unwrap();
    let status = client.process_new_packets().unwrap();
    assert_eq!(
        status.plaintext_bytes_to_read(),
        first.len() + more.len() - part.len()
    );
    drain(&mut client, &mut part);
    assert_eq!(part, [first, more].concat());
}
