use super::*;

async fn start() -> Engine {
    Engine::start(
        Config::builder()
            .outbound("test", crate::Outbound::direct())
            .build()
            .unwrap(),
    )
    .await
    .unwrap()
}

#[cfg(feature = "tun")]
#[tokio::test]
async fn tun_exit_publishes_before_waking_embedded_waiters() -> io::Result<()> {
    for result in [Ok(()), Err(io::Error::other("test TUN failure"))] {
        let engine = start().await;
        let flow = engine
            .shared
            .flow("in", &Target::new("127.0.0.1", 80)?, "tcp", Some("test"))
            .await?;
        let mut status = engine.subscribe();
        let initial = *status.borrow_and_update();
        assert!(initial.running);
        let owner = engine.shared.clone();
        owner.tasks.clone().spawn(async move {
            owner.supervise_tun(std::future::ready(result)).await;
        });
        timeout(Duration::from_secs(2), engine.wait_stopped()).await?;
        let stopped = Status {
            running: false,
            ..initial
        };
        assert_eq!(engine.status(), stopped);
        assert!(status.has_changed().unwrap());
        assert_eq!(*status.borrow_and_update(), stopped);
        assert_eq!(*engine.subscribe().borrow(), stopped);
        assert!(flow.cancel.is_cancelled());
        assert!(engine.shared.try_slot().is_none());
        assert!(
            engine
                .apply(Config::builder().build().unwrap())
                .await
                .is_err()
        );
        assert!(engine.control(Control::default()).is_err());
        drop(flow);
        assert_eq!(
            *status.borrow_and_update(),
            Status {
                connections: 0,
                ..stopped
            }
        );
        engine.shutdown().await;
        engine.shutdown().await;
        assert!(!status.has_changed().unwrap());
        drop(engine);
        assert!(!status.borrow().running);
    }
    Ok(())
}

#[cfg(feature = "tun")]
#[tokio::test]
async fn reload_keeps_revision_and_stops_only_on_failed_restoration() {
    use std::cell::RefCell;
    for (failure, restore_fails, stopped) in [
        (Some(io::ErrorKind::Other), false, false),
        (Some(io::ErrorKind::Other), true, true),
        (Some(io::ErrorKind::BrokenPipe), false, true),
        (None, false, false),
        (None, true, true),
    ] {
        let engine = start().await;
        let initial = engine.status();
        let observer = engine.subscribe();
        let restored = RefCell::new(Vec::new());
        {
            // Same lock and transaction as apply_controlled, without OS changes.
            let mut live = engine.shared.live.lock().unwrap();
            let err = engine
                .shared
                .publish_with_tuns(
                    &mut live,
                    &[1, 2, 3],
                    |&step| match (step, failure) {
                        (3, Some(kind)) => Err(io::Error::new(kind, "apply")),
                        _ => Ok(()),
                    },
                    |&step| {
                        restored.borrow_mut().push(step);
                        if step == 2 && restore_fails {
                            Err(io::Error::other("restore"))
                        } else {
                            Ok(())
                        }
                    },
                    || Err(io::Error::other("publish")),
                )
                .unwrap_err();
            assert_eq!(
                err.to_string(),
                if failure.is_some() {
                    "apply"
                } else {
                    "publish"
                }
            );
            assert_eq!(live.running, !stopped);
            assert_eq!(live.snapshot.refresh_stop.is_cancelled(), stopped);
        }
        assert_eq!(
            restored.into_inner(),
            if failure.is_some() {
                vec![2, 1]
            } else {
                vec![3, 2, 1]
            }
        );
        assert_eq!(engine.shared.stop.is_cancelled(), stopped);
        assert_eq!(
            engine.status(),
            Status {
                running: !stopped,
                ..initial
            }
        );
        assert_eq!(observer.has_changed().unwrap(), stopped);
        assert_eq!(*observer.borrow(), engine.status());
        engine.shutdown().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn concurrent_stop_and_drop_publish_once() {
    let engine = Arc::new(start().await);
    let mut observer = engine.subscribe();
    let mut callers = tokio::task::JoinSet::new();
    for index in 0..16 {
        let clone = engine.clone();
        callers.spawn(async move {
            if index % 2 == 0 {
                clone.shutdown().await;
            } else {
                clone.shared.request_stop();
            }
        });
    }
    engine.wait_stopped().await;
    assert!(!engine.status().running);
    while let Some(join) = callers.join_next().await {
        join.unwrap();
    }
    assert!(!observer.borrow_and_update().running);
    engine.shutdown().await;
    assert!(!observer.has_changed().unwrap());
    drop(engine);
    assert!(observer.changed().await.is_err());

    let engine = start().await;
    let mut observer = engine.subscribe();
    drop(engine);
    observer.changed().await.unwrap();
    assert!(!observer.borrow().running);
}

#[cfg(all(feature = "tun", feature = "hysteria2-inbound"))]
#[tokio::test]
async fn internal_stop_releases_an_idle_quic_primary_before_explicit_shutdown() -> io::Result<()> {
    let key = rcgen::KeyPair::generate().unwrap();
    let cert = rcgen::CertificateParams::new(vec!["localhost".to_owned()])
        .unwrap()
        .self_signed(&key)
        .unwrap()
        .pem();
    let password = getrandom::u64().unwrap().to_string();
    let peer = hy::Server::bind(
        "127.0.0.1:0".parse().unwrap(),
        hy::ServerConfig::new(&cert, &key.serialize_pem(), vec![password.clone()])?,
    )?;
    let mut client = crate::options::Hysteria2Client::new(peer.local_addr()?, password);
    client.tls = crate::options::ClientTls {
        server_name: "localhost".into(),
        certificate: Some(crate::options::Pem::Inline(cert)),
    };
    let cfg = Config::builder()
        .outbound("hy", crate::Outbound::Hysteria2(client))
        .build()
        .unwrap();
    let engine = Engine::start(cfg).await?;
    let ctx = engine.shared.context();
    let outbound = &ctx.snapshot.cfg.outbounds[0];
    let local = ctx
        .snapshot
        .hy_udp(&ctx, outbound, tokio::time::Instant::now() + DEADLINE)
        .await?;
    local.send("127.0.0.1:53", b"test")?;
    let hy::Request::Udp(mut remote) = timeout(Duration::from_secs(2), peer.accept()).await??
    else {
        panic!("expected UDP");
    };
    assert_eq!(remote.recv().await?.1, b"test");
    drop(local);
    // Keep Engine and its snapshot alive like an embedding application.
    // The idle primary would otherwise continue sending QUIC keepalives.
    engine
        .shared
        .supervise_tun(std::future::ready(Ok(())))
        .await;
    engine.wait_stopped().await;
    assert!(!engine.status().running);
    assert!(
        timeout(Duration::from_secs(2), remote.recv())
            .await?
            .is_err()
    );
    assert!(
        ctx.snapshot
            .hy_udp(&ctx, outbound, tokio::time::Instant::now() + DEADLINE)
            .await
            .is_err()
    );
    engine.shutdown().await;
    Ok(())
}
