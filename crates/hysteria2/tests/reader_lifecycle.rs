#![cfg(all(target_os = "linux", feature = "server"))]
//! Own a test process so descriptor counts cannot race unrelated tests.

use hopium_hysteria2::{Server, ServerConfig, UdpReceiver};
use std::{fs, io, net::UdpSocket, sync::Arc, time::Duration};
use tokio::time::timeout;

fn descriptors() -> usize {
    fs::read_dir("/proc/self/fd").unwrap().count()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn repeated_intake_shutdown_returns_descriptors_and_runtime_tasks() -> io::Result<()> {
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()]).unwrap();
    let cfg = ServerConfig::new(
        &cert.cert.pem(),
        &cert.signing_key.serialize_pem(),
        vec!["test".to_owned()],
    )?
    .with_udp_sockets(4)?
    .with_parallel_intake(true);
    let metrics = tokio::runtime::Handle::current().metrics();
    let base = (descriptors(), metrics.num_alive_tasks());
    let receiver = Arc::new(UdpReceiver::new()?);
    let mut addr = "127.0.0.1:0".parse().unwrap();
    let mut idle = None;
    for _ in 0..12 {
        let server = Server::bind(addr, cfg.clone().with_udp_receiver(receiver.clone()))?;
        addr = server.local_addr()?;
        let monitor = server.udp_intake().clone();
        assert_eq!(monitor.readers(), 4);
        timeout(Duration::from_secs(2), server.shutdown()).await?;
        assert_eq!(monitor.readers(), 0);
        assert!(monitor.failure().is_none());
        drop(UdpSocket::bind(addr)?);
        let count = descriptors();
        assert_eq!(count, *idle.get_or_insert(count));
    }
    drop(receiver);
    // shutdown_background can still be releasing reactor descriptors.
    timeout(Duration::from_secs(2), async {
        while (descriptors(), metrics.num_alive_tasks()) != base {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await?;
    eprintln!(
        "FD baseline {}, shared receiver {}, final {}, application tasks before/after {}/{}",
        base.0,
        idle.unwrap(),
        descriptors(),
        base.1,
        metrics.num_alive_tasks()
    );
    Ok(())
}
