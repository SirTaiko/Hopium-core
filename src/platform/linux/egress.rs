//! Ask the kernel for the current route of this protected socket before each dial.
//! This also catches an operator-provided main-table route pointing back at the TUN.
use netlink_packet_core::{NLM_F_REQUEST, NetlinkMessage, NetlinkPayload};
use netlink_packet_route::{
    AddressFamily, RouteNetlinkMessage,
    route::{RouteAddress, RouteAttribute, RouteMessage, RouteVia},
};
use netlink_sys::{Socket, SocketAddr, protocols::NETLINK_ROUTE};
use std::{
    ffi::CStr,
    io,
    net::IpAddr,
    os::fd::{AsRawFd, BorrowedFd},
};

pub(super) fn path(
    ip: IpAddr,
    mark: u32,
    nonblocking: bool,
) -> io::Result<crate::platform::NetworkPath> {
    let mut route = RouteMessage::default();
    route.header.address_family = if ip.is_ipv4() {
        AddressFamily::Inet
    } else {
        AddressFamily::Inet6
    };
    route.header.destination_prefix_length = if ip.is_ipv4() { 32 } else { 128 };
    route
        .attributes
        .push(RouteAttribute::Destination(ip.into()));
    if mark != 0 {
        route.attributes.push(RouteAttribute::Mark(mark));
    }
    let mut request = NetlinkMessage::from(RouteNetlinkMessage::GetRoute(route));
    request.header.flags = NLM_F_REQUEST;
    request.header.sequence_number = 1;
    request.finalize();
    let mut packet = vec![0; request.buffer_len()];
    request.serialize(&mut packet);
    let mut socket = Socket::new(NETLINK_ROUTE)?;
    socket.bind_auto()?;
    socket.connect(&SocketAddr::new(0, 0))?;
    let flags = if nonblocking {
        libc::MSG_DONTWAIT
    } else {
        // Socket owns this fd throughout the borrow. Bound the synchronous kernel lookup.
        let fd = unsafe { BorrowedFd::borrow_raw(socket.as_raw_fd()) };
        socket2::SockRef::from(&fd).set_read_timeout(Some(std::time::Duration::from_secs(1)))?;
        0
    };
    socket.send(&packet, flags)?;
    let mut bytes = Vec::with_capacity(16 * 1024);
    let (_, sender) = socket.recv_from(&mut bytes, flags)?;
    let reply = NetlinkMessage::<RouteNetlinkMessage>::deserialize(&bytes)
        .map_err(|_| io::Error::other("invalid routing response"))?;
    if sender.port_number() != 0 || reply.header.sequence_number != 1 {
        return Err(io::Error::other("unexpected routing response"));
    }
    match reply.payload {
        NetlinkPayload::InnerMessage(RouteNetlinkMessage::NewRoute(route)) => {
            let mut path = crate::platform::NetworkPath::default();
            for attr in route.attributes {
                match attr {
                    RouteAttribute::Oif(i) => path.interface = i,
                    RouteAttribute::Gateway(RouteAddress::Inet(ip))
                    | RouteAttribute::Via(RouteVia::Inet(ip)) => path.gateway = Some(ip.into()),
                    RouteAttribute::Gateway(RouteAddress::Inet6(ip))
                    | RouteAttribute::Via(RouteVia::Inet6(ip)) => path.gateway = Some(ip.into()),
                    RouteAttribute::PrefSource(RouteAddress::Inet(ip)) => {
                        path.source = Some(ip.into())
                    }
                    RouteAttribute::PrefSource(RouteAddress::Inet6(ip)) => {
                        path.source = Some(ip.into())
                    }
                    _ => {}
                }
            }
            if path.interface == 0 {
                Err(io::Error::other("route lacks an output interface"))
            } else {
                Ok(path)
            }
        }
        NetlinkPayload::Error(e) => Err(e.to_io()),
        _ => Err(io::Error::other("address has no route")),
    }
}
pub(super) fn bind_interface(socket: &socket2::Socket, index: u32) -> io::Result<()> {
    let mut name = [0; libc::IF_NAMESIZE];
    // if_indextoname returns a NUL-terminated name in the supplied IF_NAMESIZE array.
    if unsafe { libc::if_indextoname(index, name.as_mut_ptr()) }.is_null() {
        return Err(io::Error::last_os_error());
    }
    socket.bind_device(Some(unsafe { CStr::from_ptr(name.as_ptr()) }.to_bytes()))
}
