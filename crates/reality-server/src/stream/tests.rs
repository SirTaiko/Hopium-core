use super::*;
use rustls::{
    ClientConfig, ClientConnection, RootCertStore, ServerConfig, crypto::aws_lc_rs,
    pki_types::PrivatePkcs8KeyDer, version::TLS13,
};
use std::{future::poll_fn, sync::Arc, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpSocket,
    time::timeout,
};

// Use the server fork on both sides. Complete a real TLS 1.3 handshake in
// memory, then put the negotiated server state in the production Session.
async fn pair() -> io::Result<(Session, ClientConnection, TcpStream)> {
    let key = rcgen::KeyPair::generate().unwrap();
    let cert = rcgen::CertificateParams::new(vec!["localhost".to_owned()])
        .unwrap()
        .self_signed(&key)
        .unwrap();
    let mut roots = RootCertStore::empty();
    roots.add(cert.der().clone()).unwrap();
    let provider = Arc::new(aws_lc_rs::default_provider());
    let client = ClientConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(&[&TLS13])
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    let server = ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![cert.der().clone()],
            PrivatePkcs8KeyDer::from(key.serialize_der()).into(),
        )
        .unwrap();
    let mut client =
        ClientConnection::new(Arc::new(client), "localhost".try_into().unwrap()).unwrap();
    let mut server = ServerConnection::new(Arc::new(server)).unwrap();
    for _ in 0..10 {
        if client.wants_write() {
            crate::feed(&mut server, &flush(&mut client))?;
        }
        while server.wants_write() {
            let mut wire = Vec::new();
            server.write_tls(&mut wire)?;
            assert!(decrypt(&mut client, &wire)?.is_empty());
        }
        if !server.is_handshaking() && !client.is_handshaking() && !client.wants_write() {
            let listener = TcpSocket::new_v4()?;
            listener.set_send_buffer_size(8192)?;
            listener.bind("127.0.0.1:0".parse().unwrap())?;
            let listener = listener.listen(2)?;
            let (peer, (stream, _)) = tokio::try_join!(
                TcpStream::connect(listener.local_addr()?),
                listener.accept()
            )?;
            peer.set_nodelay(true)?;
            stream.set_nodelay(true)?;
            return Ok((Session::new(stream, server), client, peer));
        }
    }
    panic!("handshake stalled")
}

fn flush(client: &mut ClientConnection) -> Vec<u8> {
    let mut wire = Vec::new();
    while client.wants_write() {
        assert_ne!(client.write_tls(&mut wire).unwrap(), 0);
    }
    wire
}

fn encrypt(client: &mut ClientConnection, payload: &[u8]) -> Vec<u8> {
    client.writer().write_all(payload).unwrap();
    flush(client)
}

fn decrypt(client: &mut ClientConnection, mut wire: &[u8]) -> io::Result<Vec<u8>> {
    let mut data = Vec::new();
    while !wire.is_empty() {
        assert_ne!(client.read_tls(&mut wire)?, 0);
        client.process_new_packets().unwrap();
        let mut buf = [0; 3001];
        loop {
            match client.reader().read(&mut buf) {
                Ok(0) => break,
                Ok(n) => data.extend_from_slice(&buf[..n]),
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                Err(e) => return Err(e),
            }
        }
    }
    Ok(data)
}

const END: [u8; 10] = [1, 0, 2, 0, 3, 7, 8, 0, 0, 0];

#[tokio::test]
async fn end_keeps_plaintext_multiple_records_key_update_and_close_notify() -> io::Result<()> {
    let (mut session, mut client, mut peer) = pair().await?;
    let mut wire = encrypt(&mut client, &[&END[..], b"tail"].concat());
    let mut expected = b"tail".to_vec();
    for i in 0..24 {
        if i == 3 {
            client.refresh_traffic_keys().unwrap();
        }
        let payload = vec![i; 8000 + i as usize];
        wire.extend(encrypt(&mut client, &payload));
        expected.extend(payload);
    }
    client.send_close_notify();
    wire.extend(flush(&mut client));
    let sender = async {
        peer.write_all(&wire).await?;
        peer.shutdown().await?;
        let mut reply = Vec::new();
        peer.read_to_end(&mut reply).await?;
        assert_eq!(decrypt(&mut client, &reply)?, b"still writable");
        assert_eq!(client.reader().read(&mut [0])?, 0);
        Ok::<_, io::Error>(())
    };
    let receiver = async {
        let mut end = [0; END.len()];
        session.read_exact(&mut end).await?;
        assert_eq!(end, END);
        session.release_record_alignment();
        #[cfg(target_os = "linux")]
        assert!(session.direct_reader().is_none());
        let mut actual = Vec::new();
        let mut buffer = vec![0; 128 * 1024];
        let mut largest = 0;
        loop {
            let n = session.read(&mut buffer).await?;
            if n == 0 {
                break;
            }
            largest = largest.max(n);
            actual.extend_from_slice(&buffer[..n]);
        }
        assert_eq!(actual, expected);
        assert!(largest > 16384, "no multi-record read: {largest}");
        session.write_all(b"still writable").await?;
        session.shutdown().await
    };
    timeout(Duration::from_secs(5), async {
        tokio::try_join!(sender, receiver)
    })
    .await??;
    Ok(())
}

#[tokio::test]
async fn aligned_direct_leaves_the_following_socket_bytes_untouched() -> io::Result<()> {
    let (mut session, mut client, mut peer) = pair().await?;
    let mut direct = END;
    direct[0] = 2;
    let mut wire = encrypt(&mut client, &direct);
    wire.extend_from_slice(b"raw bytes");
    peer.write_all(&wire).await?;
    peer.shutdown().await?;
    let mut frame = [0; 10];
    session.read_exact(&mut frame).await?;
    assert_eq!(frame, direct);
    #[cfg(target_os = "linux")]
    assert!(session.direct_reader().is_some());
    let mut bytes = [0; 9];
    let mut result = ReadBuf::new(&mut bytes);
    while result.remaining() > 0 {
        let old = result.remaining();
        poll_fn(|cx| session.raw_read(cx, &mut result)).await?;
        assert!(result.remaining() < old);
    }
    assert_eq!(&bytes, b"raw bytes");
    session.write_all(b"tls reply").await?;
    session.shutdown().await?;
    let mut reply = Vec::new();
    peer.read_to_end(&mut reply).await?;
    assert_eq!(decrypt(&mut client, &reply)?, b"tls reply");
    Ok(())
}

#[tokio::test]
async fn switching_with_a_partial_header_or_body_keeps_ciphertext() -> io::Result<()> {
    for cut in [1, 2, 3, 4, 5, 6, 13, 39] {
        let (mut session, mut client, mut peer) = pair().await?;
        let wire = encrypt(&mut client, &[4; 250]);
        peer.write_all(&wire[..cut]).await?;
        session.socket.readable().await?;
        let mut buf = [0; 300];
        let mut read = ReadBuf::new(&mut buf);
        assert!(
            Pin::new(&mut session)
                .poll_read(
                    &mut Context::from_waker(std::task::Waker::noop()),
                    &mut read
                )
                .is_pending()
        );
        assert_eq!(session.filled, cut);
        session.release_record_alignment();
        for piece in wire[cut..].chunks(3) {
            peer.write_all(piece).await?;
        }
        timeout(Duration::from_secs(1), session.read_exact(&mut buf[..250])).await??;
        assert_eq!(buf[..250], [4; 250]);
    }
    Ok(())
}

#[tokio::test]
async fn full_plaintext_and_a_slow_reader_preserve_the_ciphertext_tail() -> io::Result<()> {
    let (mut session, mut client, mut peer) = pair().await?;
    // The pinned fork starts applying backpressure above 16 KiB.
    for i in [3, 4] {
        crate::feed(&mut session.tls, &encrypt(&mut client, &[i; 16384]))?;
    }
    let mut wire = Vec::new();
    for i in 5..=9 {
        wire.extend(encrypt(&mut client, &[i; 16384]));
    }
    client.send_close_notify();
    wire.extend(flush(&mut client));
    let mut input = wire.as_slice();
    assert_eq!(
        session.tls.read_tls(&mut input).unwrap_err().kind(),
        io::ErrorKind::Other
    );
    assert_eq!(input.len(), wire.len());
    session.release_record_alignment();
    peer.write_all(&wire).await?;
    for i in 3..=9 {
        let mut data = [0; 16384];
        for chunk in data.chunks_mut(113) {
            session.read_exact(chunk).await?;
        }
        assert!(data.iter().all(|&b| b == i));
    }
    assert_eq!(session.read(&mut [0]).await?, 0);
    Ok(())
}

#[tokio::test]
async fn record_aligned_read_progresses_under_write_pressure() -> io::Result<()> {
    let (mut session, mut client, mut peer) = pair().await?;
    assert!(session.receive == Receive::RecordAligned);
    // Keep the peer's reader stopped until a short inbound record is read.
    let data: Vec<_> = (0..2_097_152).map(|i| (i % 251) as u8).collect();
    let mut sent = 0;
    while sent < data.len() {
        match timeout(Duration::from_millis(150), session.write(&data[sent..])).await {
            Ok(result) => {
                let n = result?;
                assert_ne!(n, 0);
                sent += n;
            }
            Err(_) => break,
        }
    }
    assert!(
        sent > 0 && sent < data.len(),
        "could not induce TCP pressure"
    );
    assert!(session.offset < session.write.len(), "no pending TLS bytes");
    peer.write_all(&encrypt(&mut client, b"?")).await?;
    let mut peek = [0u8; 1];
    let limit = Duration::from_secs(1);
    assert_eq!(
        timeout(limit, session.socket.peek(&mut peek))
            .await
            .expect("no inbound record")?,
        1
    );
    assert_eq!(
        timeout(limit, session.read_u8())
            .await
            .expect("record read blocked despite readable socket")?,
        b'?'
    );
    assert!(session.receive == Receive::RecordAligned);
    let mut reply = Vec::new();
    timeout(Duration::from_secs(5), async {
        tokio::try_join!(
            async {
                session.write_all(&data[sent..]).await?;
                session.shutdown().await
            },
            peer.read_to_end(&mut reply)
        )
    })
    .await??;
    assert_eq!(decrypt(&mut client, &reply)?, data);
    Ok(())
}

#[tokio::test]
async fn pending_partial_write_does_not_block_a_short_read() -> io::Result<()> {
    let (mut session, mut client, mut peer) = pair().await?;
    session.release_record_alignment();
    let data: Vec<_> = (0..1_048_576).map(|i| (i % 251) as u8).collect();
    session.socket.writable().await?;
    let mut sent = 0;
    while sent < data.len() {
        match Pin::new(&mut session).poll_write(
            &mut Context::from_waker(std::task::Waker::noop()),
            &data[sent..],
        ) {
            Poll::Ready(Ok(n)) => {
                assert_ne!(n, 0);
                sent += n;
            }
            Poll::Ready(Err(e)) => return Err(e),
            Poll::Pending => break,
        }
    }
    assert!(sent > 0 && sent < data.len());
    assert!(session.offset < session.write.len());
    peer.write_all(&encrypt(&mut client, b"?")).await?;
    assert_eq!(
        timeout(Duration::from_secs(1), session.read_u8()).await??,
        b'?'
    );
    let mut reply = Vec::new();
    timeout(Duration::from_secs(5), async {
        tokio::try_join!(
            async {
                session.write_all(&data[sent..]).await?;
                session.shutdown().await
            },
            peer.read_to_end(&mut reply)
        )
    })
    .await??;
    assert_eq!(decrypt(&mut client, &reply)?, data);
    Ok(())
}

#[tokio::test]
async fn buffered_mode_still_rejects_bad_size_tag_and_truncation() -> io::Result<()> {
    for fault in 0..3 {
        let (mut session, mut client, mut peer) = pair().await?;
        session.release_record_alignment();
        let mut wire = encrypt(&mut client, b"test");
        match fault {
            0 => wire[3..5].copy_from_slice(&18433u16.to_be_bytes()),
            1 => *wire.last_mut().unwrap() ^= 1,
            _ => wire.truncate(7),
        }
        peer.write_all(&wire).await?;
        peer.shutdown().await?;
        let err = session.read_u8().await.unwrap_err();
        assert_eq!(
            err.kind(),
            if fault == 2 {
                io::ErrorKind::UnexpectedEof
            } else {
                io::ErrorKind::InvalidData
            }
        );
    }
    Ok(())
}

#[tokio::test]
async fn authenticated_prefix_precedes_an_error_in_a_later_record() -> io::Result<()> {
    for size in [197, 3173, 16384] {
        let (mut session, mut client, _peer) = pair().await?;
        session.release_record_alignment();
        let data = vec![0x5a; size];
        // Coalesce both records explicitly. With a short first record a
        // single call to process_new_packets can encounter both of them.
        let mut wire = encrypt(&mut client, &data);
        wire.extend(encrypt(&mut client, b"bad"));
        *wire.last_mut().unwrap() ^= 1;
        session.record = wire;
        session.filled = session.record.len();
        let mut got = Vec::new();
        let mut buf = [0; 257];
        loop {
            match session.read(&mut buf).await {
                Ok(0) => panic!("missing record error"),
                Ok(n) => got.extend_from_slice(&buf[..n]),
                Err(e) => {
                    assert_eq!(e.kind(), io::ErrorKind::InvalidData);
                    break;
                }
            }
        }
        assert_eq!(got.len(), data.len());
        assert_eq!(got, data);
    }
    Ok(())
}

#[tokio::test]
async fn short_reply_flushes_immediately_and_bulk_write_is_bounded() -> io::Result<()> {
    let (mut session, mut client, mut peer) = pair().await?;
    session.socket.writable().await?;
    session.write_all(b"ready").await?;
    // No explicit flush or second write to trigger the short reply.
    timeout(Duration::from_secs(2), async {
        let mut reply = Vec::new();
        let mut wire = [0; 512];
        while reply.len() < 5 {
            let n = peer.read(&mut wire).await?;
            assert_ne!(n, 0);
            reply.extend(decrypt(&mut client, &wire[..n])?);
        }
        assert_eq!(reply, b"ready");
        Ok::<_, io::Error>(())
    })
    .await??;
    let data = vec![0x31; 2 * WRITE_BATCH];
    assert_eq!(session.write(&data).await?, WRITE_BATCH);
    let mut wire = Vec::new();
    timeout(Duration::from_secs(2), async {
        tokio::try_join!(session.shutdown(), peer.read_to_end(&mut wire))
    })
    .await??;
    assert_eq!(decrypt(&mut client, &wire)?, data[..WRITE_BATCH]);
    Ok(())
}

#[tokio::test]
async fn split_writer_keeps_its_wakeup_during_a_buffered_read() -> io::Result<()> {
    split_wakeup(true).await
}

#[tokio::test]
async fn split_writer_keeps_its_wakeup_during_an_aligned_read() -> io::Result<()> {
    split_wakeup(false).await
}

async fn split_wakeup(buffered: bool) -> io::Result<()> {
    let (mut session, mut client, mut peer) = pair().await?;
    if buffered {
        session.release_record_alignment();
    }
    let data = vec![3; 2_097_152];
    let mut sent = 0;
    while sent < data.len() {
        let Ok(write) = timeout(Duration::from_millis(150), session.write(&data[sent..])).await
        else {
            break;
        };
        let n = write?;
        assert_ne!(n, 0);
        sent += n;
    }
    assert!(sent > 0 && sent < data.len() && session.offset < session.write.len());
    peer.write_all(&encrypt(&mut client, b"?")).await?;
    assert_eq!(
        timeout(Duration::from_secs(1), session.socket.peek(&mut [0])).await??,
        1
    );

    // Poll a flush on a different task before the reader checks the socket.
    // The writer must wake when the peer finally drains the send buffer.
    let (mut rx, mut tx) = tokio::io::split(session);
    let writer = tokio::spawn(async move {
        tx.flush().await?;
        tx.shutdown().await
    });
    tokio::task::yield_now().await;
    assert!(!writer.is_finished());
    assert_eq!(timeout(Duration::from_secs(1), rx.read_u8()).await??, b'?');
    let mut reply = Vec::new();
    timeout(Duration::from_secs(2), async {
        tokio::try_join!(
            async { writer.await.map_err(io::Error::other)? },
            peer.read_to_end(&mut reply)
        )
    })
    .await
    .expect("writer wake lost")?;
    assert_eq!(decrypt(&mut client, &reply)?, &data[..sent]);
    Ok(())
}
