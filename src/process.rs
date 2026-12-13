//! Attribute a local socket to its executable. Cache the result on its admitted
//! flow only; a reused port or PID must not inherit another flow's decision.
#[cfg(all(feature = "process", any(target_os = "linux", windows)))]
use std::path::PathBuf;
use std::{net::SocketAddr, sync::Arc};
use tokio::sync::Semaphore;

#[derive(Clone, Copy)]
#[cfg_attr(not(feature = "process"), allow(dead_code))]
pub(crate) struct Peer {
    pub source: SocketAddr,
    pub destination: SocketAddr,
    pub network: &'static str,
}
impl Peer {
    pub fn tcp(source: SocketAddr, destination: SocketAddr) -> Self {
        Self {
            source,
            destination,
            network: "tcp",
        }
    }
}
#[derive(Clone)]
pub(crate) struct Owners(Arc<Semaphore>);
impl Default for Owners {
    fn default() -> Self {
        Self(Arc::new(Semaphore::new(2)))
    }
}
impl Owners {
    pub async fn name(&self, peer: Peer) -> Option<String> {
        let slot = self.0.clone().acquire_owned().await.ok()?;
        tokio::task::spawn_blocking(move || {
            let _slot = slot;
            lookup(peer)
        })
        .await
        .ok()
        .flatten()
    }
}
#[cfg(all(feature = "process", any(target_os = "linux", windows)))]
fn lookup(peer: Peer) -> Option<String> {
    use netstat2::{
        AddressFamilyFlags as Af, ProtocolFlags as Proto, ProtocolSocketInfo as Socket,
    };
    let source = peer.source;
    let ipv4 = source.is_ipv4();
    let sockets = netstat2::get_sockets_info(
        if ipv4 { Af::IPV4 } else { Af::IPV6 },
        if peer.network == "tcp" {
            Proto::TCP
        } else {
            Proto::UDP
        },
    )
    .ok()?;
    let mut rank = 0;
    let mut pids = Vec::new();
    for socket in sockets {
        if socket.local_port() != source.port() {
            continue;
        }
        let candidate = match &socket.protocol_socket_info {
            Socket::Tcp(tcp)
                if tcp.local_addr == source.ip()
                    && tcp.remote_addr == peer.destination.ip()
                    && tcp.remote_port == peer.destination.port() =>
            {
                2
            }
            Socket::Udp(udp) if udp.local_addr == source.ip() => 2,
            Socket::Udp(udp) if udp.local_addr.is_unspecified() => 1,
            _ => continue,
        };
        if candidate < rank {
            continue;
        }
        if candidate > rank {
            pids.clear();
            rank = candidate;
        }
        pids.extend(socket.associated_pids);
    }
    pids.sort_unstable();
    pids.dedup();
    // Shared/wildcard UDP endpoints may represent more than one application.
    // Select a name only when each candidate can be identified and they agree.
    let mut name = None;
    for pid in pids {
        let path = executable(pid)?;
        let candidate = path.file_name()?.to_str()?;
        if name.as_deref().is_some_and(|known| known != candidate) {
            return None;
        }
        name = Some(candidate.to_owned());
    }
    name
}
#[cfg(all(feature = "process", target_os = "linux"))]
fn executable(pid: u32) -> Option<PathBuf> {
    std::fs::read_link(format!("/proc/{pid}/exe")).ok()
}
#[cfg(all(feature = "process", windows))]
fn executable(pid: u32) -> Option<PathBuf> {
    use std::{ffi::OsString, os::windows::ffi::OsStringExt};
    use windows_sys::Win32::{
        Foundation::CloseHandle,
        System::Threading::{
            OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION, QueryFullProcessImageNameW,
        },
    };
    let mut path = vec![0u16; 32768];
    let mut len = path.len() as u32;
    // Windows owns the process object; the borrowed buffer lives until the
    // synchronous query returns. Every successful OpenProcess is closed here.
    let success = unsafe {
        let h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if h.is_null() {
            return None;
        }
        let ok = QueryFullProcessImageNameW(h, 0, path.as_mut_ptr(), &mut len);
        CloseHandle(h);
        ok != 0
    };
    success.then(|| PathBuf::from(OsString::from_wide(&path[..len as usize])))
}
#[cfg(not(all(feature = "process", any(windows, target_os = "linux"))))]
fn lookup(_: Peer) -> Option<String> {
    None
}
