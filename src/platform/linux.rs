#[cfg(feature = "tun")]
mod command;
mod egress;
#[cfg(feature = "tun")]
mod lease;
#[cfg(feature = "tun")]
pub(super) mod redirect;
mod resolved;
pub(crate) mod splice;
use super::*;
#[cfg(feature = "tun")]
use std::{
    collections::BTreeSet,
    os::linux::net::SocketAddrExt,
    os::unix::net::{SocketAddr as UnixAddr, UnixListener},
    sync::Arc,
};
use std::{fs, os::unix::fs::MetadataExt, process::Command};

#[cfg(feature = "tun")]
const IP: &str = "/usr/sbin/ip";
const BUS: &str = "/usr/bin/busctl";
#[cfg(feature = "tun")]
const RESOLVE: &str = "/usr/bin/resolvectl";
const MANAGER: &str = "org.freedesktop.resolve1";

fn cmd(program: &str, args: &[&str]) -> io::Result<std::process::Output> {
    Command::new(program).args(args).env("LC_ALL", "C").output()
}
#[cfg(feature = "tun")]
fn run(program: &str, args: &[&str]) -> io::Result<()> {
    let output = if program == IP {
        let mut command = Command::new(IP);
        command::with_net_admin(&mut command);
        command.args(args).output()?
    } else {
        cmd(program, args)?
    };
    if output.status.success() {
        Ok(())
    } else {
        Err(io::Error::other(format!(
            "network operation {} {} failed: {}",
            program,
            args.first().unwrap_or(&""),
            String::from_utf8_lossy(&output.stderr).trim()
        )))
    }
}
const MARK_PREFIX: u32 = 0x4d560000;
const MARK_MASK: u32 = 0xffff0000;
fn mark(index: u32) -> u32 {
    MARK_PREFIX | (index & !MARK_MASK)
}
pub(super) fn udp_path(peer: SocketAddr, tun: Option<u32>) -> io::Result<NetworkPath> {
    lookup_path(peer, tun, false)
}

pub(super) fn lookup_path(
    peer: SocketAddr,
    tun: Option<u32>,
    nonblocking: bool,
) -> io::Result<NetworkPath> {
    let own = tun.filter(|i| *i != 0 && !peer.ip().is_loopback());
    let path = egress::path(peer.ip(), own.map(mark).unwrap_or(0), nonblocking)?;
    if own == Some(path.interface) {
        return Err(invalid("egress route re-enters its own TUN interface"));
    }
    Ok(path)
}

pub(super) fn protect(socket: &Socket, peer: SocketAddr, index: u32) -> io::Result<()> {
    if peer.ip().is_loopback() {
        return Ok(());
    }
    protect_path(socket, peer, index, udp_path(peer, Some(index))?)
}
pub(super) fn protect_path(
    socket: &Socket,
    peer: SocketAddr,
    index: u32,
    path: NetworkPath,
) -> io::Result<()> {
    if peer.ip().is_loopback() {
        return Ok(());
    }
    if index == 0 {
        egress::bind_interface(socket, path.interface)
    } else {
        socket.set_mark(mark(index))
    }
}

pub(super) fn protect_dns_link(socket: &Socket, tun: u32, link: u32) -> io::Result<()> {
    if link == tun {
        return Err(invalid("physical DNS points at the TUN"));
    }
    if tun != 0 {
        socket.set_mark(mark(tun))?;
    }
    egress::bind_interface(socket, link)
}

fn resolved_in_namespace() -> io::Result<()> {
    // The D-Bus socket can be bind-mounted into a different network namespace.
    // Verify the live resolver's namespace before addressing any link by ifindex.
    let response = cmd(
        BUS,
        &[
            "--system",
            "call",
            "org.freedesktop.DBus",
            "/org/freedesktop/DBus",
            "org.freedesktop.DBus",
            "GetConnectionUnixProcessID",
            "s",
            MANAGER,
        ],
    )?;
    let pid = std::str::from_utf8(&response.stdout)
        .ok()
        .and_then(|s| s.trim().strip_prefix("u "))
        .and_then(|s| s.parse::<u32>().ok())
        .ok_or_else(|| invalid("systemd-resolved unavailable in this namespace"))?;
    let own = fs::metadata("/proc/self/ns/net")?;
    let matches = match fs::metadata(format!("/proc/{pid}/ns/net")) {
        Ok(owner) => own.ino() == owner.ino() && own.dev() == owner.dev(),
        Err(e)
            if matches!(
                e.kind(),
                io::ErrorKind::PermissionDenied | io::ErrorKind::NotFound
            ) =>
        {
            resolved::same_namespace(pid)?
        }
        Err(e) => return Err(e),
    };
    if !matches {
        return Err(invalid(
            "systemd-resolved belongs to a different network namespace",
        ));
    }
    Ok(())
}
fn property<T: serde::de::DeserializeOwned>(
    path: &str,
    interface: &str,
    field: &str,
) -> io::Result<T> {
    let out = cmd(
        BUS,
        &[
            "--system",
            "--json=short",
            "get-property",
            MANAGER,
            path,
            interface,
            field,
        ],
    )?;
    if !out.status.success() {
        return Err(invalid("systemd-resolved property unavailable"));
    }
    #[derive(serde::Deserialize)]
    struct Property<T> {
        data: T,
    }
    serde_json::from_slice::<Property<T>>(&out.stdout)
        .map(|p| p.data)
        .map_err(|_| invalid("invalid systemd-resolved property"))
}
pub(super) fn physical_dns(index: u32, question: &str) -> io::Result<Vec<(u32, IpAddr)>> {
    if index != 0 && resolved_in_namespace().is_ok() {
        let path = "/org/freedesktop/resolve1";
        let manager = "org.freedesktop.resolve1.Manager";
        let mut available = Vec::<(u32, IpAddr)>::new();
        for (link, af, data) in property::<Vec<(u32, i32, Vec<u8>)>>(path, manager, "DNS")? {
            if link == index {
                continue;
            }
            let ip = match af {
                libc::AF_INET => <[u8; 4]>::try_from(data).ok().map(IpAddr::from),
                libc::AF_INET6 => <[u8; 16]>::try_from(data).ok().map(IpAddr::from),
                _ => None,
            };
            if let Some(ip) = ip {
                available.push((link, ip));
            }
        }
        let name = question.trim_end_matches('.').to_ascii_lowercase();
        let mut best = None;
        let mut links = Vec::new();
        for (link, domain, _) in property::<Vec<(u32, String, bool)>>(path, manager, "Domains")? {
            if !available.iter().any(|(i, _)| *i == link) {
                continue;
            }
            let domain = domain.trim_end_matches('.').to_ascii_lowercase();
            if !domain.is_empty()
                && name != domain
                && !name.strip_suffix(&domain).is_some_and(|p| p.ends_with('.'))
            {
                continue;
            }
            if best.is_none_or(|n| domain.len() > n) {
                links.clear();
                best = Some(domain.len());
            }
            if best == Some(domain.len()) {
                links.push(link);
            }
        }
        if best.is_none() {
            for (link, _) in &available {
                if links.contains(link) {
                    continue;
                }
                if *link == 0 {
                    links.push(*link);
                    continue;
                }
                let digits = link.to_string();
                let bytes = digits.as_bytes();
                let object = format!(
                    "/org/freedesktop/resolve1/link/_{:02x}{}",
                    bytes[0],
                    &digits[1..]
                );
                if property::<bool>(&object, "org.freedesktop.resolve1.Link", "DefaultRoute")? {
                    links.push(*link);
                }
            }
        }
        let mut servers = Vec::new();
        for (link, ip) in available {
            if links.contains(&link) && !servers.contains(&(link, ip)) {
                servers.push((link, ip));
            }
        }
        return Ok(servers);
    }
    let conf = fs::read_to_string("/etc/resolv.conf")?;
    let servers = conf
        .lines()
        .filter_map(|line| {
            let mut parts = line.split_whitespace();
            if parts.next() != Some("nameserver") {
                return None;
            }
            let text = parts.next()?;
            if let Some((address, zone)) = text.split_once('%') {
                let ip = address.parse::<std::net::Ipv6Addr>().ok()?;
                let link = zone.parse::<u32>().ok().or_else(|| {
                    let name = std::ffi::CString::new(zone).ok()?;
                    // The NUL-terminated name lives throughout the libc call.
                    Some(unsafe { libc::if_nametoindex(name.as_ptr()) })
                })?;
                (link != 0 && link != index).then_some((link, ip.into()))
            } else {
                text.parse::<IpAddr>().ok().map(|ip| (0, ip))
            }
        })
        .filter(|(_, ip)| index == 0 || !ip.is_loopback())
        .collect();
    Ok(servers)
}

#[cfg(feature = "tun")]
pub(crate) struct Routes {
    pub(crate) redirect: Option<Arc<redirect::Redirect>>,
    worker: Option<lease::Lease>,
    prefixes: BTreeSet<IpNet>,
    name: String,
    table: String,
    dns_link: Option<String>,
    _lease: UnixListener,
}
#[cfg(feature = "tun")]
impl Routes {
    fn route(&self, add: bool, prefix: IpNet) -> io::Result<()> {
        let family = if prefix.addr().is_ipv4() { "-4" } else { "-6" };
        let operation = if add { "add" } else { "del" };
        run(
            IP,
            &[
                family,
                "route",
                operation,
                &prefix.to_string(),
                "dev",
                &self.name,
                "table",
                &self.table,
            ],
        )
    }
    pub fn install(cfg: &Inbound, device: &tun_rs::AsyncDevice) -> io::Result<Self> {
        let idx = device.if_index()?;
        let name = device.name()?;
        let table = cfg.iproute2_table_index.to_string();
        let lease = UnixListener::bind_addr(&UnixAddr::from_abstract_name(
            format!("hopium-core.route-table.{table}").as_bytes(),
        )?)?;
        let worker = cfg.auto_route.then(lease::Lease::spawn).transpose()?;
        let mut owner = Self {
            redirect: None,
            worker,
            prefixes: BTreeSet::new(),
            name,
            table,
            dns_link: None,
            _lease: lease,
        };
        let prefixes = captured_prefixes(cfg)?;
        let mark = format!("{MARK_PREFIX:#x}/{MARK_MASK:#x}");
        for (family, v4) in [("-4", true), ("-6", false)] {
            if !cfg.auto_route {
                break;
            }
            let enabled = cfg.address.iter().any(|a| a.addr().is_ipv4() == v4);
            if !enabled && !cfg.strict_route {
                continue;
            }
            let rules = cmd(IP, &["-j", family, "rule", "show"])?;
            let records: Vec<serde_json::Value> = serde_json::from_slice(&rules.stdout)
                .map_err(|_| invalid("cannot inspect policy rules"))?;
            let first = u64::from(cfg.iproute2_rule_index);
            if records.iter().any(|r| {
                r["priority"]
                    .as_u64()
                    .is_some_and(|p| (first..=first + 2).contains(&p))
                    || r["table"].as_str() == Some(&owner.table)
                    || r["table"].as_u64() == Some(u64::from(cfg.iproute2_table_index))
            }) {
                return Err(io::Error::new(
                    io::ErrorKind::AlreadyExists,
                    "TUN policy rule or table in use",
                ));
            }
            let existing = cmd(IP, &["-j", family, "route", "show", "table", &owner.table])?;
            if !existing.status.success()
                && !String::from_utf8_lossy(&existing.stderr).contains("FIB table does not exist")
            {
                return Err(invalid("cannot inspect routing table"));
            }
            if existing.status.success()
                && !serde_json::from_slice::<Vec<serde_json::Value>>(&existing.stdout)
                    .is_ok_and(|v| v.is_empty())
            {
                return Err(io::Error::new(
                    io::ErrorKind::AlreadyExists,
                    "TUN routing table in use",
                ));
            }

            if !enabled {
                owner
                    .worker
                    .as_mut()
                    .unwrap()
                    .request(&format!("rule {family} {first} {mark} unreachable"))?;
                continue;
            }
            // One route per captured prefix. All routes have our unique device and dedicated table.
            for &net in prefixes.iter().filter(|n| n.addr().is_ipv4() == v4) {
                owner.route(true, net)?;
                owner.prefixes.insert(net);
            }
            // Preserve explicit local/connected routes in the normal full-tunnel case.
            if cfg.route_address.is_empty() {
                owner
                    .worker
                    .as_mut()
                    .unwrap()
                    .request(&format!("rule {family} {first} {mark} main"))?;
            }
            owner.worker.as_mut().unwrap().request(&format!(
                "rule {family} {} {mark} {}",
                first + 1,
                owner.table
            ))?;
        }
        if cfg.auto_redirect {
            let redirect = Arc::new(redirect::Redirect::open(cfg)?);
            redirect.enable(
                owner
                    .worker
                    .as_mut()
                    .expect("automatic routing has a policy lease"),
                cfg,
                &owner.name,
                idx,
            )?;
            owner.redirect = Some(redirect);
        }
        if cfg.dns_mode != crate::options::TunDns::Disabled {
            resolved_in_namespace()?;
            let link = idx.to_string();
            let addresses: Vec<String> = cfg.dns_address.iter().map(ToString::to_string).collect();
            let mut args = vec!["dns", link.as_str()];
            args.extend(addresses.iter().map(String::as_str));
            run(RESOLVE, &args)?;
            owner.dns_link = Some(link.clone());
            run(RESOLVE, &["domain", &link, "~."])?;
            run(RESOLVE, &["default-route", &link, "yes"])?;
        }
        Ok(owner)
    }
    pub fn update(
        &mut self,
        old: &Inbound,
        next: &Inbound,
        device: &tun_rs::AsyncDevice,
    ) -> io::Result<()> {
        if !next.auto_route
            || (old.route_exclude_address == next.route_exclude_address
                && old.auto_redirect == next.auto_redirect)
        {
            return Ok(());
        }
        let index = device.if_index()?;
        let next_prefixes: BTreeSet<_> = captured_prefixes(next)?.into_iter().collect();
        let redirect = match (&self.redirect, next.auto_redirect) {
            (None, true) => Some(Arc::new(redirect::Redirect::open(next)?)),
            _ => self.redirect.clone(),
        };
        let plan: Vec<_> = next_prefixes
            .difference(&self.prefixes)
            .map(|&prefix| (true, prefix))
            .chain(
                self.prefixes
                    .difference(&next_prefixes)
                    .map(|&prefix| (false, prefix)),
            )
            .collect();
        let mut applied = 0;
        let attempt = (|| {
            // Install replacement prefixes before withdrawing replaced ones.
            for &(add, prefix) in &plan {
                self.route_change(add, prefix)?;
                applied += 1;
            }
            if old.auto_redirect != next.auto_redirect {
                let lease = self
                    .worker
                    .as_mut()
                    .expect("automatic routing has a policy lease");
                match (self.redirect.is_some(), next.auto_redirect) {
                    (false, true) => redirect
                        .as_ref()
                        .unwrap()
                        .enable(lease, next, &self.name, index)?,
                    (true, enable) => {
                        let op = if enable { "create" } else { "delete" };
                        lease.request(&format!("redirect hopium_tun_{index} {op}"))?;
                    }
                    (false, false) => unreachable!("previous redirect configuration owns a table"),
                }
            }
            Ok(())
        })();
        if let Err(error) = attempt {
            let mut rollback_error = None;
            for &(add, prefix) in plan[..applied].iter().rev() {
                if let Err(undo_error) = self.route_change(!add, prefix) {
                    rollback_error = Some(undo_error);
                }
            }
            return Err(rollback_error.map_or(error, |undo_error| {
                io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    format!("failed to restore Linux TUN routes: {undo_error}"),
                )
            }));
        }
        // Keep the accepted streams and the original redirect ports alive while
        // a transition drains existing conntrack associations.
        self.redirect = redirect;
        Ok(())
    }
    fn route_change(&mut self, add: bool, prefix: IpNet) -> io::Result<()> {
        self.route(add, prefix)?;
        if add {
            self.prefixes.insert(prefix);
        } else {
            self.prefixes.remove(&prefix);
        }
        Ok(())
    }
}
#[cfg(feature = "tun")]
impl Drop for Routes {
    fn drop(&mut self) {
        if let Some(link) = &self.dns_link
            && resolved_in_namespace().is_ok()
        {
            let _ = run(RESOLVE, &["revert", link]);
        }
        drop(self.worker.take());
        for &prefix in self.prefixes.iter().rev() {
            if self.route(false, prefix).is_err() {
                tracing::warn!("failed to remove owned Linux TUN policy");
            }
        }
    }
}
