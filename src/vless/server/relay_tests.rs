//! Exercise the actual Replay<Vision> dispatcher with a TCP carrier. The
//! record-aligned TLS carrier has separate Session tests.
use super::*;
use crate::{Config, Engine, platform::splice, sniff::Replay};
use bytes::BytesMut;
use std::time::Duration;
use tokio::net::TcpListener;

async fn pair() -> io::Result<(TcpStream, TcpStream)> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let (a, (b, _)) = tokio::try_join!(
        TcpStream::connect(listener.local_addr()?),
        listener.accept()
    )?;
    Ok((a, b))
}

async fn read_reply(client: &mut TcpStream) -> io::Result<()> {
    let mut reply = Vec::new();
    client.read_to_end(&mut reply).await?;
    assert_eq!(reply[..16], [0x42; 16]);
    assert_eq!(&reply[21..26], b"reply");
    Ok(())
}

#[tokio::test]
async fn more_than_32_tls_and_direct_flows_keep_their_relay_and_half_closes() -> io::Result<()> {
    timeout(Duration::from_secs(12), async {
        let engine = Engine::start(
            Config::builder()
                .optimisation(crate::Optimisation::Server)
                .outbound("d", crate::Outbound::direct())
                .build()
                .unwrap(),
        )
        .await?;
        let mut active = Vec::new();
        let data = vec![37; 12_000];
        let tail = vec![42; 33_000];
        let mut total = 0;
        // Hold every previous connection open, including all TLS-only
        // readers, as the direct readers exhaust the real splice slots.
        for i in 0..76 {
            let (mut client, inner) = pair().await?;
            let listener = TcpListener::bind("127.0.0.1:0").await?;
            let target = Target::from_socket(listener.local_addr()?)?;
            let flow = engine.shared.flow("v", &target, "tcp", Some("d")).await?;
            let (mut outgoing, (mut origin, _)) =
                tokio::try_join!(flow.open_tcp(), listener.accept())?;
            let mut vision = Vision::server(Box::new(inner), [0x42; 16], Command::Tcp);
            let mode = if i < 40 { 1 } else { 2 };
            let mut frame = vec![mode, 0, 0, 0, 4];
            frame[1..3].copy_from_slice(&(data.len() as u16).to_be_bytes());
            frame.extend_from_slice(&data);
            frame.extend_from_slice(&[0x77; 4]);
            client.write_all(&frame).await?;
            let mut expected = Vec::new();
            let prefix = if i % 2 == 0 {
                // Simulate sniffing past End/Direct while the decoded
                // frame still contains bytes. No permit can skip them.
                assert_eq!(vision.read_u8().await?, data[0]);
                expected.extend_from_slice(&data[1..]);
                BytesMut::new()
            } else {
                expected.extend_from_slice(b"pre");
                expected.extend_from_slice(&data);
                BytesMut::from(&b"pre"[..])
            };
            let mut replay = Replay::new(vision, prefix);
            let task = tokio::spawn(async move {
                splice::try_relay(&flow, &mut replay, &mut *outgoing)
                    .await
                    .expect("lost Vision relay")?;
                Ok::<_, io::Error>(flow.bytes.bytes())
            });
            client.write_all(&tail).await?;
            expected.extend_from_slice(&tail);
            let mut actual = vec![0; expected.len()];
            origin.read_exact(&mut actual).await?;
            assert_eq!(actual, expected);
            total += actual.len() as u64;
            active.push((client, origin, task, actual.len() as u64));
        }
        let count = active.len() as u64;
        for (i, (mut client, mut origin, task, tx)) in active.into_iter().enumerate() {
            if i % 2 == 0 {
                client.shutdown().await?;
                assert_eq!(origin.read(&mut [0]).await?, 0);
            }
            origin.write_all(b"reply").await?;
            origin.shutdown().await?;
            read_reply(&mut client).await?;
            if i % 2 != 0 {
                client.shutdown().await?;
                assert_eq!(origin.read(&mut [0]).await?, 0);
            }
            assert_eq!(task.await??, (tx, 5));
        }
        let traffic = engine.route_traffic();
        assert_eq!(
            (traffic.direct_upload, traffic.direct_download),
            (total, 5 * count)
        );
        engine.shutdown().await;
        Ok(())
    })
    .await?
}

#[tokio::test]
async fn cancellation_before_during_and_after_mode_selection() -> io::Result<()> {
    let engine = Engine::start(
        Config::builder()
            .outbound("d", crate::Outbound::direct())
            .build()
            .unwrap(),
    )
    .await?;
    for frame in [
        &[][..],
        &[1, 0, 3],
        &[1, 0, 1, 0, 0, 7],
        &[2, 0, 1, 0, 0, 7],
        &[2, 0, 0, 0, 0, 7],
    ] {
        let (mut client, inner) = pair().await?;
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let target = Target::from_socket(listener.local_addr()?)?;
        let flow = engine.shared.flow("v", &target, "tcp", Some("d")).await?;
        let (out, (mut origin, _)) = tokio::try_join!(flow.open_tcp(), listener.accept())?;
        let vision = Vision::server(Box::new(inner), [0x42; 16], Command::Tcp);
        let cancel = flow.cancel.clone();
        let task =
            tokio::spawn(
                async move { flow.relay(Replay::new(vision, BytesMut::new()), out).await },
            );
        client.write_all(frame).await?;
        if frame.len() >= 6 {
            assert_eq!(timeout(Duration::from_secs(2), origin.read_u8()).await??, 7);
        }
        tokio::task::yield_now().await;
        cancel.cancel();
        timeout(Duration::from_secs(2), task).await???;
        assert_eq!(engine.status().connections, 0);
    }
    engine.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn ready_reply_preceding_a_reset_gets_a_turn_on_eof() -> io::Result<()> {
    use std::any::Any;

    timeout(Duration::from_secs(8), async {
        let engine = Engine::start(
            Config::builder()
                .optimisation(crate::Optimisation::Server)
                .outbound("d", crate::Outbound::direct())
                .build()
                .unwrap(),
        )
        .await?;
        for mode in [1, 2] {
            for reset in [false, true] {
                let (mut client, inner) = pair().await?;
                let listener = TcpListener::bind("127.0.0.1:0").await?;
                let target = Target::from_socket(listener.local_addr()?)?;
                let flow = engine.shared.flow("v", &target, "tcp", Some("d")).await?;
                let (mut outgoing, (mut origin, _)) =
                    tokio::try_join!(flow.open_tcp(), listener.accept())?;
                // Consume the entire header before invoking the relay, just
                // as a sniffed stream can do. Leave only EOF in this half.
                client.write_all(&[mode, 0, 1, 0, 0, 7]).await?;
                client.shutdown().await?;
                inner.readable().await?;
                inner.writable().await?;
                let mut vision = Vision::server(Box::new(inner), [0x42; 16], Command::Tcp);
                assert_eq!(vision.read_u8().await?, 7);
                let mut replay = Replay::new(vision, BytesMut::new());
                origin.write_all(b"reply").await?;
                let meter = (&*outgoing as &dyn Any)
                    .downcast_ref::<crate::meter::Meter>()
                    .unwrap();
                let far = (&*meter.stream as &dyn Any)
                    .downcast_ref::<TcpStream>()
                    .unwrap();
                let mut probe = [0; 5];
                assert_eq!(far.peek(&mut probe).await?, 5);
                assert_eq!(&probe, b"reply");
                if reset {
                    socket2::SockRef::from(&origin).set_linger(Some(Duration::ZERO))?;
                    drop(origin);
                    while far.peer_addr().is_ok() {
                        tokio::task::yield_now().await;
                    }
                    assert_eq!(far.peek(&mut probe).await?, 5);
                } else {
                    origin.shutdown().await?;
                }
                let result = splice::try_relay(&flow, &mut replay, &mut *outgoing)
                    .await
                    .expect("Vision relay");
                if reset {
                    let error = result.expect_err("an origin reset must be reported");
                    assert!(matches!(
                        error.kind(),
                        io::ErrorKind::NotConnected | io::ErrorKind::ConnectionReset
                    ));
                } else {
                    result?;
                }
                drop(replay);
                let mut received = Vec::new();
                client.read_to_end(&mut received).await?;
                assert!(
                    received.len() >= 26,
                    "queued reply was skipped, mode={mode}, reset={reset}"
                );
                assert_eq!(&received[21..26], b"reply");
                assert_eq!(flow.bytes.bytes().1, 5);
            }
        }
        engine.shutdown().await;
        Ok(())
    })
    .await?
}
