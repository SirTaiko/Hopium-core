//! Linux handoff from a parent that created/configured the device and owns its routes.
//! The parent supplies an inherited TUN fd, inbound tag, interface prefix and MTU.
#[cfg(target_os = "linux")]
#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    use hopium_core::{Config, Engine, Inbound, adopt_linux_tun, options::Tun};
    use std::os::fd::{FromRawFd, OwnedFd};
    let mut args = std::env::args().skip(1);
    let inherited: i32 = args.next().ok_or("missing inherited TUN fd")?.parse()?;
    let tag = args.next().ok_or("missing tag")?;
    let address = args.next().ok_or("missing interface prefix")?.parse()?;
    let mtu = args.next().ok_or("missing MTU")?.parse()?;
    let config = Config::builder()
        .inbound(
            &tag,
            Inbound::Tun(Tun {
                address: vec![address],
                mtu,
                ..Tun::default()
            }),
        )
        .build()?;
    // Duplicating the descriptor obtains an independent owned handle or EBADF.
    let copy = unsafe { libc::fcntl(inherited, libc::F_DUPFD_CLOEXEC, 3) };
    if copy < 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    let dev = adopt_linux_tun(unsafe { OwnedFd::from_raw_fd(copy) })?;
    let engine = Engine::start_with_tun(config, [(tag, dev)].into()).await?;
    println!("ready {}", engine.tun_interfaces()[0].1);
    let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
    tokio::select! {_=term.recv()=>{},_=tokio::signal::ctrl_c()=>{}}
    engine.shutdown().await;
    Ok(())
}
#[cfg(not(target_os = "linux"))]
fn main() {
    eprintln!("This example expects a Linux TUN descriptor");
}
