use hopium_core::vless::{self, Command};
use std::io;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

#[cfg(feature = "vless-inbound")]
#[tokio::test]
async fn plain_udp_drains_relayed_frames_before_closing_on_remote_eof() -> io::Result<()> {
    use hopium_core::{Config, Engine, Inbound, options::VlessServer};
    use tokio::net::{TcpListener, TcpStream};
    use tokio::time::{Duration, timeout};

    let remote = TcpListener::bind("127.0.0.1:0").await?;
    let cfg = Config::builder()
        .inbound(
            "in",
            Inbound::Vless(VlessServer {
                listen: ([127, 0, 0, 1], 0).into(),
                users: vec![[1; 16]],
                reality: None,
            }),
        )
        .outbound(
            "peer",
            hopium_core::Outbound::vless(remote.local_addr()?, [1; 16]),
        )
        .build()
        .unwrap();
    let engine = Engine::start(cfg).await?;
    timeout(Duration::from_secs(5), async {
        let tcp = TcpStream::connect(engine.listeners()[0].1).await?;
        let mut client = vless::client(tcp, &[1; 16], Command::Udp, "192.0.2.1", 53).await?;
        vless::write_packet(&mut client, b"start").await?;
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
            let reply = vless::read_packet(&mut client)
                .await
                .unwrap_or_else(|e| panic!("only {id}/7 complete frames arrived: {e}"));
            assert_eq!(reply, [id; 160]);
        }
        assert_eq!(client.read(&mut [0]).await?, 0);
        Ok::<_, io::Error>(())
    })
    .await??;
    engine.shutdown().await;
    Ok(())
}

#[cfg(feature = "vless-inbound")]
#[tokio::test]
async fn plain_udp_forwards_bursts_in_both_directions() -> io::Result<()> {
    use hopium_core::{Config, Engine, Inbound, options::VlessServer};
    use std::time::Duration;
    use tokio::{
        net::{TcpStream, UdpSocket},
        time::timeout,
    };
    let cfg = Config::builder()
        .inbound(
            "in",
            Inbound::Vless(VlessServer {
                listen: ([127, 0, 0, 1], 0).into(),
                users: vec![[1; 16]],
                reality: None,
            }),
        )
        .build()
        .unwrap();
    let engine = Engine::start(cfg).await?;
    let origin = UdpSocket::bind("127.0.0.1:0").await?;
    let tcp = TcpStream::connect(engine.listeners()[0].1).await?;
    let mut stream = vless::client(
        tcp,
        &[1; 16],
        Command::Udp,
        "127.0.0.1",
        origin.local_addr()?.port(),
    )
    .await?;
    vless::write_packet(&mut stream, b"start").await?;
    let mut buf = [0; 1024];
    let (n, src) = timeout(Duration::from_secs(2), origin.recv_from(&mut buf)).await??;
    assert_eq!(&buf[..n], b"start");
    for id in 0..32 {
        origin.send_to(&[id; 160], src).await?;
    }
    for id in 0..32 {
        let packet = timeout(Duration::from_secs(2), vless::read_packet(&mut stream))
            .await
            .unwrap_or_else(|_| panic!("only {id}/32 replies arrived"))?;
        assert_eq!(packet, [id; 160]);
    }
    for (count, size) in [(32, 160), (9, 3072), (24, 1152)] {
        let mut frames = Vec::new();
        for id in 0..count {
            vless::write_packet(&mut frames, &vec![id; size]).await?;
        }
        stream.write_all(&frames).await?;
        let mut buf = vec![0; size + 1];
        for id in 0..count {
            let (n, peer) = timeout(Duration::from_secs(2), origin.recv_from(&mut buf))
                .await
                .unwrap_or_else(|_| panic!("only {id}/{count} requests of {size} bytes arrived"))?;
            assert_eq!(peer, src);
            assert_eq!(&buf[..n], vec![id; size]);
        }
    }
    engine.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn request_is_authenticated_before_any_destination_is_read() {
    let (mut client, mut server) = tokio::io::duplex(64);
    client.write_all(&[0; 17]).await.unwrap();
    let err = vless::accept(&mut server, &[[1; 16]]).await.err().unwrap();
    assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
}

#[tokio::test]
async fn client_can_send_before_a_fragmented_response_and_half_close() {
    let (transport, mut peer) = tokio::io::duplex(8);
    let server = async {
        let req = vless::accept(&mut peer, &[[1; 16]]).await.unwrap();
        assert_eq!(
            (req.command, req.host.as_str(), req.port),
            (Command::Tcp, "echo.test", 443)
        );
        let mut data = Vec::new();
        peer.read_to_end(&mut data).await.unwrap();
        assert_eq!(data, b"start");
        peer.write_all(&[0]).await.unwrap();
        tokio::task::yield_now().await;
        peer.write_all(b"\0after EOF").await.unwrap();
        peer.shutdown().await.unwrap();
    };
    let client = async {
        let mut stream = vless::client(transport, &[1; 16], Command::Tcp, "echo.test", 443)
            .await
            .unwrap();
        stream.write_all(b"start").await.unwrap();
        stream.shutdown().await.unwrap();
        let mut bytes = Vec::new();
        stream.read_to_end(&mut bytes).await.unwrap();
        assert_eq!(bytes, b"after EOF");
    };
    tokio::join!(server, client);
}

#[tokio::test]
async fn udp_preserves_empty_and_large_datagrams_and_rejects_overflow() {
    let (mut a, mut b) = tokio::io::duplex(13);
    let payload = vec![42; u16::MAX as usize];
    let send = async {
        for packet in [&[][..], payload.as_slice()] {
            vless::write_packet(&mut a, packet).await.unwrap();
        }
        let err = vless::write_packet(&mut a, &vec![0; 65536])
            .await
            .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        a.shutdown().await.unwrap();
    };
    let receive = async {
        assert!(vless::read_packet(&mut b).await.unwrap().is_empty());
        assert_eq!(vless::read_packet(&mut b).await.unwrap(), payload);
        assert!(vless::read_packet(&mut b).await.is_err());
    };
    tokio::join!(send, receive);
}

#[tokio::test]
async fn xudp_amount_is_bounded_and_empty_reply_is_preserved() {
    let mut invalid: &[u8] = &[255, 255];
    assert_eq!(
        vless::reality::read_xudp_from(&mut invalid)
            .await
            .unwrap_err()
            .kind(),
        io::ErrorKind::InvalidData
    );
    let mut empty: &[u8] = &[0, 4, 0, 0, 2, 1, 0, 0];
    assert_eq!(
        vless::reality::read_xudp_from(&mut empty).await.unwrap(),
        (None, Vec::new())
    );
}

#[cfg(feature = "vless-inbound")]
#[tokio::test]
async fn reality_preserves_fragmented_records_and_the_fallback_prefix() -> io::Result<()> {
    use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
    use hopium_reality_server::{Accepted, Server};
    use std::time::Duration;
    use tokio::{
        net::{TcpListener, TcpStream},
        time::timeout,
    };

    async fn pair() -> io::Result<(TcpStream, TcpStream)> {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let (a, (b, _)) = tokio::try_join!(
            TcpStream::connect(listener.local_addr()?),
            listener.accept()
        )?;
        Ok((a, b))
    }

    let config = Server::new(
        "cover.test",
        "127.0.0.1",
        443,
        &URL_SAFE_NO_PAD.encode([7; 32]),
        &[String::new()],
    )?;
    // Two records start an incomplete ClientHello. An unexpected record
    // must switch to fallback, including the header already consumed.
    let prefix = [
        22, 3, 1, 0, 6, 1, 0, 1, 0, 3, 3, 22, 3, 3, 0, 4, 0, 0, 0, 0, 21, 3, 3, 0, 2,
    ];
    for records in [&prefix[..], &[22, 3, 3, 0, 0], &[22, 3, 3, 64, 1], b"plain"] {
        timeout(Duration::from_secs(5), async {
            let (mut probe, client) = pair().await?;
            let (cover, mut origin) = pair().await?;
            let relay = async {
                let Accepted::Fallback(mut input, mut output) =
                    config.accept_with_cover(client, cover).await?
                else {
                    panic!("unexpected authentication")
                };
                tokio::io::copy(&mut input, &mut output).await?;
                output.shutdown().await
            };
            let send = async {
                for part in records.chunks(3) {
                    probe.write_all(part).await?;
                    tokio::task::yield_now().await;
                }
                probe.write_all(b"tail").await?;
                probe.shutdown().await
            };
            let mut observed = Vec::new();
            tokio::try_join!(relay, send, origin.read_to_end(&mut observed))?;
            assert_eq!(observed, [records, b"tail"].concat());
            io::Result::Ok(())
        })
        .await??;
    }
    Ok(())
}
