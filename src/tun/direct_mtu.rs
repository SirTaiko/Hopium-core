//! Connected Direct UDP has a measurable physical IP path. Only a synchronous
//! EMSGSIZE that agrees with that path and the exact submitted payload is eligible.
use super::ip::{Ip, u16be};
use std::io;
use tokio::net::UdpSocket;

#[cfg(target_os = "linux")]
mod os {
    use super::*;
    use std::{mem::size_of_val, os::fd::AsRawFd};
    pub fn too_large(e: &io::Error) -> bool {
        e.raw_os_error() == Some(libc::EMSGSIZE)
    }
    pub fn fragmentation(s: &UdpSocket, v6: bool, allow: bool) -> io::Result<()> {
        let (level, opt) = if v6 {
            (libc::IPPROTO_IPV6, libc::IPV6_MTU_DISCOVER)
        } else {
            (libc::IPPROTO_IP, libc::IP_MTU_DISCOVER)
        };
        let val = if allow {
            libc::IP_PMTUDISC_DONT
        } else {
            libc::IP_PMTUDISC_DO
        };
        let r = unsafe {
            libc::setsockopt(
                s.as_raw_fd(),
                level,
                opt,
                (&val as *const i32).cast(),
                size_of_val(&val) as _,
            )
        };
        if r == 0 {
            Ok(())
        } else {
            Err(io::Error::last_os_error())
        }
    }
    pub fn path_mtu(s: &UdpSocket, v6: bool) -> Option<usize> {
        let (level, opt) = if v6 {
            (libc::IPPROTO_IPV6, libc::IPV6_MTU)
        } else {
            (libc::IPPROTO_IP, libc::IP_MTU)
        };
        let mut val = 0i32;
        let mut len = size_of_val(&val) as libc::socklen_t;
        let r = unsafe {
            libc::getsockopt(
                s.as_raw_fd(),
                level,
                opt,
                (&mut val as *mut i32).cast(),
                &mut len,
            )
        };
        (r == 0 && len as usize == size_of_val(&val) && val > 0).then_some(val as usize)
    }
}
#[cfg(windows)]
mod os {
    use super::*;
    use std::{mem::size_of_val, os::windows::io::AsRawSocket};
    use windows_sys::Win32::Networking::WinSock::*;
    pub fn too_large(e: &io::Error) -> bool {
        e.raw_os_error() == Some(WSAEMSGSIZE)
    }
    pub fn fragmentation(s: &UdpSocket, v6: bool, allow: bool) -> io::Result<()> {
        let (level, opt) = if v6 {
            (IPPROTO_IPV6, IPV6_DONTFRAG)
        } else {
            (IPPROTO_IP, IP_DONTFRAGMENT)
        };
        let val = i32::from(!allow);
        let r = unsafe {
            setsockopt(
                s.as_raw_socket() as SOCKET,
                level,
                opt,
                (&val as *const i32).cast(),
                size_of_val(&val) as _,
            )
        };
        if r == 0 {
            Ok(())
        } else {
            Err(io::Error::from_raw_os_error(unsafe { WSAGetLastError() }))
        }
    }
    pub fn path_mtu(s: &UdpSocket, v6: bool) -> Option<usize> {
        let (level, opt) = if v6 {
            (IPPROTO_IPV6, IPV6_MTU)
        } else {
            (IPPROTO_IP, IP_MTU)
        };
        let mut val = 0u32;
        let mut len = size_of_val(&val) as i32;
        let r = unsafe {
            getsockopt(
                s.as_raw_socket() as SOCKET,
                level,
                opt,
                (&mut val as *mut u32).cast(),
                &mut len,
            )
        };
        (r == 0 && len as usize == size_of_val(&val) && val > 0).then_some(val as usize)
    }
}
#[cfg(not(any(windows, target_os = "linux")))]
mod os {
    use super::*;
    pub fn too_large(_: &io::Error) -> bool {
        false
    }
    pub fn fragmentation(_: &UdpSocket, _: bool, _: bool) -> io::Result<()> {
        Ok(())
    }
    pub fn path_mtu(_: &UdpSocket, _: bool) -> Option<usize> {
        None
    }
}
pub(crate) use os::{fragmentation, too_large};

pub(crate) fn inner_limit(s: &UdpSocket, v6: bool, quote: &[u8], payload: usize) -> Option<usize> {
    let inner = Ip::parse(quote, true)?;
    let hdr = quote.get(inner.header..inner.header + 8)?;
    if inner.protocol != 17 || usize::from(u16be(&hdr[4..])) != payload + 8 {
        return None;
    }
    let physical = os::path_mtu(s, v6)?;
    let outer_header = if v6 { 40 } else { 20 };
    // An earlier ICMP error can surface on a later send. Verify that this
    // payload really is too large for the connected socket's current route.
    if payload + 8 + outer_header <= physical {
        return None;
    }
    let advertised = (physical.checked_sub(outer_header)? + inner.header)
        .max(if inner.src.is_ipv4() { 68 } else { 1280 });
    (advertised < inner.length).then_some(advertised)
}
