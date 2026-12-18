//! Routes through a PF_ROUTE socket (§C.arch T18). Default routes stay
//! configd's: a `/0` is installed as two `/1` halves, all or nothing.

use std::io;
use std::net::{IpAddr, Ipv4Addr};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::sync::atomic::{AtomicI32, Ordering};

use ipnet::IpNet;

use super::sockaddr::{self, Sa};
use crate::split::halves;
use crate::{PlatformError, Route, RouteVia, Uplink};

type Result<T> = std::result::Result<T, PlatformError>;

const HDR: usize = 92;
const RTAX_DST: usize = 0;
const RTAX_GATEWAY: usize = 1;
const RTAX_NETMASK: usize = 2;
const RTAX_MAX: usize = 8;

static SEQ: AtomicI32 = AtomicI32::new(1);

/// A routing message as the kernel sends it back.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct Msg {
    pub kind: u8,
    pub index: u16,
    pub flags: i32,
    pub pid: i32,
    pub seq: i32,
    pub errno: i32,
    pub sas: [Option<Vec<u8>>; RTAX_MAX],
}

impl Msg {
    fn sa(&self, i: usize) -> Option<Sa> {
        self.sas[i].as_deref().map(sockaddr::parse)
    }
}

pub(crate) fn build(kind: i32, flags: i32, seq: i32, sas: &[(usize, Vec<u8>)]) -> Vec<u8> {
    let mut addrs = 0i32;
    let mut body = Vec::new();
    let mut sorted: Vec<&(usize, Vec<u8>)> = sas.iter().collect();
    sorted.sort_by_key(|(i, _)| *i);
    for (i, sa) in sorted {
        addrs |= 1 << i;
        body.extend_from_slice(sa);
        body.resize(body.len() + sockaddr::roundup(sa.len()) - sa.len(), 0);
    }
    let mut b = vec![0u8; HDR];
    let len = (HDR + body.len()) as u16;
    b[0..2].copy_from_slice(&len.to_ne_bytes());
    b[2] = libc::RTM_VERSION as u8;
    b[3] = kind as u8;
    b[8..12].copy_from_slice(&flags.to_ne_bytes());
    b[12..16].copy_from_slice(&addrs.to_ne_bytes());
    b[20..24].copy_from_slice(&seq.to_ne_bytes());
    b.extend_from_slice(&body);
    b
}

/// One message from the front of `b`, and its length.
pub(crate) fn parse(b: &[u8]) -> Option<(Msg, usize)> {
    let ne16 = |o: usize| Some(u16::from_ne_bytes(b.get(o..o + 2)?.try_into().ok()?));
    let ne32 = |o: usize| Some(i32::from_ne_bytes(b.get(o..o + 4)?.try_into().ok()?));
    let len = usize::from(ne16(0)?);
    if len < HDR || len > b.len() || b[2] != libc::RTM_VERSION as u8 {
        return None;
    }
    let addrs = ne32(12)?;
    let mut msg = Msg {
        kind: b[3],
        index: ne16(4)?,
        flags: ne32(8)?,
        pid: ne32(16)?,
        seq: ne32(20)?,
        errno: ne32(24)?,
        sas: Default::default(),
    };
    let mut off = HDR;
    for (i, slot) in msg.sas.iter_mut().enumerate() {
        if addrs & (1 << i) == 0 {
            continue;
        }
        let sa_len = usize::from(*b.get(off)?);
        let end = (off + sa_len).min(len);
        *slot = Some(b[off..end].to_vec());
        off += sockaddr::roundup(sa_len);
    }
    Some((msg, len))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Hop {
    Link(u16),
    Router(IpAddr, u16),
}

/// None: the interface is gone (its routes went with it).
fn hop(via: &RouteVia) -> Option<Hop> {
    match via {
        RouteVia::Interface { iface } => super::index(iface).map(Hop::Link),
        RouteVia::Gateway { addr, iface } => super::index(iface).map(|i| Hop::Router(*addr, i)),
    }
}

pub(crate) fn add(route: &Route) -> Result<()> {
    let hop =
        hop(&route.via).ok_or_else(|| PlatformError::NoSuchInterface(route.iface().into()))?;
    if let Hop::Router(addr, _) = hop
        && addr.is_ipv4() != route.dest.addr().is_ipv4()
    {
        return Err(PlatformError::Os(format!(
            "route {}: gateway family differs",
            route.dest
        )));
    }
    // A Gateway that is the uplink's own router: XNU refuses a route to a host
    // via itself (EADDRNOTAVAIL), and the connected route already reaches it
    // (more specific than a Full tunnel's halves): no pin (B28).
    if let Hop::Router(addr, _) = hop
        && is_host(route.dest)
        && route.dest.addr() == addr
    {
        return Err(PlatformError::AlreadyExists(format!(
            "route {} is its own gateway",
            route.dest
        )));
    }
    let parts = halves(route.dest);
    for (i, dest) in parts.iter().enumerate() {
        if let Err(e) = add_one(*dest, hop, route.iface()) {
            for done in parts[..i].iter().rev() {
                let _ = remove_one(*done, hop);
            }
            return Err(e);
        }
    }
    Ok(())
}

pub(crate) fn remove(route: &Route) -> Result<()> {
    let Some(hop) = hop(&route.via) else {
        return Ok(());
    };
    let mut first = Ok(());
    for dest in halves(route.dest) {
        let r = remove_one(dest, hop);
        if first.is_ok() {
            first = r;
        }
    }
    first
}

fn is_host(dest: IpNet) -> bool {
    dest.prefix_len() == dest.max_prefix_len()
}

fn add_one(dest: IpNet, hop: Hop, iface: &str) -> Result<()> {
    match send_add(dest, hop) {
        Ok(()) => Ok(()),
        Err(e) if e.raw_os_error() == Some(libc::EEXIST) => {
            // macOS clones host routes for remote peers it talked to; one
            // for the Gateway would block its pin. Replace a clone, never a
            // route someone installed.
            let clone = get(dest)?.filter(|ex| {
                ex.flags & libc::RTF_WASCLONED != 0 && ex.flags & libc::RTF_STATIC == 0
            });
            if clone.is_none() {
                return Err(PlatformError::AlreadyExists(format!("route {dest}")));
            }
            delete(dest).or_else(|e| esrch_ok(e, dest))?;
            send_add(dest, hop).map_err(|e| match e.raw_os_error() {
                Some(libc::EEXIST) => PlatformError::AlreadyExists(format!("route {dest}")),
                _ => os(&format!("add route {dest}"), &e),
            })
        }
        // XNU refuses an inet6 route into an interface without IPv6 (B8):
        // a link-local attaches IPv6; it dies with the utun.
        Err(e)
            if e.raw_os_error() == Some(libc::ENETUNREACH)
                && dest.addr().is_ipv6()
                && matches!(hop, Hop::Link(_)) =>
        {
            super::addr::attach_ipv6(iface)?;
            send_add(dest, hop).map_err(|e| os(&format!("add route {dest}"), &e))
        }
        Err(e) => Err(os(&format!("add route {dest}"), &e)),
    }
}

fn send_add(dest: IpNet, hop: Hop) -> io::Result<()> {
    let mut flags = libc::RTF_UP | libc::RTF_STATIC;
    let mut sas = vec![(RTAX_DST, sockaddr::inet(dest.network()))];
    match hop {
        Hop::Link(index) => sas.push((RTAX_GATEWAY, sockaddr::link(index))),
        Hop::Router(addr, index) => {
            flags |= libc::RTF_GATEWAY;
            sas.push((RTAX_GATEWAY, sockaddr::inet(addr)));
            sas.push((libc::RTAX_IFP as usize, sockaddr::link(index)));
        }
    }
    if is_host(dest) {
        flags |= libc::RTF_HOST;
    } else {
        sas.push((RTAX_NETMASK, sockaddr::mask(&dest)));
    }
    send(libc::RTM_ADD, flags, &sas)
}

fn remove_one(dest: IpNet, hop: Hop) -> Result<()> {
    match hop {
        Hop::Router(addr, index) => remove_routed(dest, addr, index),
        Hop::Link(index) => {
            let Some(ex) = get(dest)? else {
                return Ok(());
            };
            if ex.index != index || ex.flags & libc::RTF_GATEWAY != 0 {
                return Ok(());
            }
            delete(dest).or_else(|e| esrch_ok(e, dest))
        }
    }
}

/// RTM_GET for a Gateway on the uplink subnet returns the kernel's scoped
/// ARP entry, not the pin beside it (B58): find our route in the table
/// itself. A delete by destination may hit a scoped clone first, so each
/// round deletes once and looks again; the pin staying is an error (V52).
fn remove_routed(dest: IpNet, addr: IpAddr, index: u16) -> Result<()> {
    for _ in 0..3 {
        if !own_present(dest, addr, index)? {
            return Ok(());
        }
        delete(dest).or_else(|e| esrch_ok(e, dest))?;
    }
    if own_present(dest, addr, index)? {
        return Err(PlatformError::Os(format!(
            "route {dest} via {addr} still present after delete"
        )));
    }
    Ok(())
}

fn own_present(dest: IpNet, addr: IpAddr, index: u16) -> Result<bool> {
    let family = if dest.addr().is_ipv4() {
        libc::AF_INET
    } else {
        libc::AF_INET6
    };
    let routes =
        dump_gateway_routes(family).map_err(|e| os(&format!("list routes for {dest}"), &e))?;
    Ok(routes.iter().any(|m| is_own(m, dest, addr, index)))
}

/// The Daemon's route to `dest` through router `addr` on interface `index`:
/// static and unscoped. Scoped entries for the same host (an ARP entry, a
/// clone through the router) are the kernel's.
fn is_own(m: &Msg, dest: IpNet, addr: IpAddr, index: u16) -> bool {
    m.flags & libc::RTF_IFSCOPE == 0
        && m.flags & libc::RTF_STATIC != 0
        && m.index == index
        && m.sa(RTAX_GATEWAY) == Some(Sa::Inet(addr))
        && exact(m, dest)
}

fn delete(dest: IpNet) -> io::Result<()> {
    let mut sas = vec![(RTAX_DST, sockaddr::inet(dest.network()))];
    let flags = if is_host(dest) {
        libc::RTF_HOST
    } else {
        sas.push((RTAX_NETMASK, sockaddr::mask(&dest)));
        0
    };
    send(libc::RTM_DELETE, flags, &sas)
}

fn esrch_ok(e: io::Error, dest: IpNet) -> Result<()> {
    match e.raw_os_error() {
        Some(libc::ESRCH) => Ok(()),
        _ => Err(os(&format!("delete route {dest}"), &e)),
    }
}

/// The route for exactly `dest` (same prefix), if any.
fn get(dest: IpNet) -> Result<Option<Msg>> {
    let host = is_host(dest);
    let mut sas = vec![(RTAX_DST, sockaddr::inet(dest.network()))];
    if !host {
        sas.push((RTAX_NETMASK, sockaddr::mask(&dest)));
    }
    let reply = match roundtrip(libc::RTM_GET, if host { libc::RTF_HOST } else { 0 }, &sas) {
        Ok(reply) => reply,
        Err(e) if e.raw_os_error() == Some(libc::ESRCH) => return Ok(None),
        Err(e) => return Err(os(&format!("get route {dest}"), &e)),
    };
    Ok(exact(&reply, dest).then_some(reply))
}

/// A lookup returns the best match; keep it only when it is `dest` itself.
fn exact(reply: &Msg, dest: IpNet) -> bool {
    if reply.sa(RTAX_DST) != Some(Sa::Inet(dest.network())) {
        return false;
    }
    let host_route = reply.flags & libc::RTF_HOST != 0;
    if is_host(dest) {
        return host_route;
    }
    !host_route
        && reply.sas[RTAX_NETMASK]
            .as_deref()
            .is_some_and(|m| sockaddr::mask_prefix(m, dest.addr().is_ipv6()) == dest.prefix_len())
}

fn os(what: &str, e: &io::Error) -> PlatformError {
    PlatformError::Os(format!("{what}: {e}"))
}

pub(crate) fn socket() -> io::Result<OwnedFd> {
    // SAFETY: plain socket(2); the descriptor is owned right below.
    let fd = unsafe { libc::socket(libc::PF_ROUTE, libc::SOCK_RAW, libc::AF_UNSPEC) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `fd` is fresh and owned by nobody else.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

fn write(fd: &OwnedFd, msg: &[u8]) -> io::Result<()> {
    // SAFETY: `msg` is a live buffer of `msg.len()` bytes.
    let n = unsafe { libc::write(fd.as_raw_fd(), msg.as_ptr().cast(), msg.len()) };
    if n < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

pub(crate) fn read(fd: &OwnedFd, buf: &mut [u8]) -> io::Result<usize> {
    // SAFETY: `buf` is writable for `buf.len()` bytes.
    let n = unsafe { libc::read(fd.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len()) };
    if n < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(n as usize)
}

/// Errors (`EEXIST`, `ESRCH`) come back from write(2).
fn send(kind: i32, flags: i32, sas: &[(usize, Vec<u8>)]) -> io::Result<()> {
    let fd = socket()?;
    write(
        &fd,
        &build(kind, flags, SEQ.fetch_add(1, Ordering::Relaxed), sas),
    )
}

fn roundtrip(kind: i32, flags: i32, sas: &[(usize, Vec<u8>)]) -> io::Result<Msg> {
    let fd = socket()?;
    let tv = libc::timeval {
        tv_sec: 2,
        tv_usec: 0,
    };
    // SAFETY: `tv` lives across the call; size given matches.
    let rc = unsafe {
        libc::setsockopt(
            fd.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_RCVTIMEO,
            (&raw const tv).cast(),
            std::mem::size_of::<libc::timeval>() as libc::socklen_t,
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    let seq = SEQ.fetch_add(1, Ordering::Relaxed);
    write(&fd, &build(kind, flags, seq, sas))?;
    // SAFETY: getpid(2) cannot fail.
    let pid = unsafe { libc::getpid() };
    let mut buf = vec![0u8; 4096];
    loop {
        let n = read(&fd, &mut buf)?;
        let Some((msg, _)) = parse(&buf[..n]) else {
            continue;
        };
        if msg.pid == pid && msg.seq == seq && i32::from(msg.kind) == kind {
            if msg.errno != 0 {
                return Err(io::Error::from_raw_os_error(msg.errno));
            }
            return Ok(msg);
        }
    }
}

/// Routes of `family` with a gateway, from `sysctl NET_RT_FLAGS`.
fn dump_gateway_routes(family: i32) -> io::Result<Vec<Msg>> {
    let mut mib = [
        libc::CTL_NET,
        libc::PF_ROUTE,
        0,
        family,
        libc::NET_RT_FLAGS,
        libc::RTF_GATEWAY,
    ];
    let mut buf: Vec<u8> = Vec::new();
    for _ in 0..4 {
        let mut len: libc::size_t = 0;
        // SAFETY: size query: null buffer, `len` written.
        let rc = unsafe {
            libc::sysctl(
                mib.as_mut_ptr(),
                mib.len() as u32,
                std::ptr::null_mut(),
                &mut len,
                std::ptr::null_mut(),
                0,
            )
        };
        if rc != 0 {
            return Err(io::Error::last_os_error());
        }
        buf.resize(len + len / 2 + 256, 0);
        let mut got = buf.len();
        // SAFETY: `buf` is writable for `got` bytes; kernel writes back the used size.
        let rc = unsafe {
            libc::sysctl(
                mib.as_mut_ptr(),
                mib.len() as u32,
                buf.as_mut_ptr().cast(),
                &mut got,
                std::ptr::null_mut(),
                0,
            )
        };
        if rc == 0 {
            buf.truncate(got);
            let mut out = Vec::new();
            let mut off = 0;
            while let Some((msg, len)) = buf.get(off..).and_then(parse) {
                out.push(msg);
                off += len;
            }
            return Ok(out);
        }
        let e = io::Error::last_os_error();
        if e.raw_os_error() != Some(libc::ENOMEM) {
            return Err(e);
        }
    }
    Err(io::Error::from_raw_os_error(libc::ENOMEM))
}

/// A default route through a router: an uplink if its interface qualifies.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Candidate {
    pub index: u16,
    pub router: Ipv4Addr,
    pub scoped: bool,
}

pub(crate) fn default_candidates() -> io::Result<Vec<Candidate>> {
    Ok(dump_gateway_routes(libc::AF_INET)?
        .iter()
        .filter_map(candidate)
        .collect())
}

fn candidate(msg: &Msg) -> Option<Candidate> {
    if msg.flags & libc::RTF_UP == 0
        || msg.sa(RTAX_DST)? != Sa::Inet(IpAddr::V4(Ipv4Addr::UNSPECIFIED))
    {
        return None;
    }
    let prefix = msg.sas[RTAX_NETMASK]
        .as_deref()
        .map_or(0, |m| sockaddr::mask_prefix(m, false));
    if prefix != 0 || msg.flags & libc::RTF_HOST != 0 {
        return None;
    }
    let Sa::Inet(IpAddr::V4(router)) = msg.sa(RTAX_GATEWAY)? else {
        return None;
    };
    Some(Candidate {
        index: msg.index,
        router,
        scoped: msg.flags & libc::RTF_IFSCOPE != 0,
    })
}

/// Uplink among candidates already limited to physical interfaces: the
/// unscoped default wins; else (OverridePrimary demoted it to scoped) the
/// previous uplink while it stays; else the lowest interface index.
pub(crate) fn choose(cands: &[(String, Candidate)], previous: Option<&Uplink>) -> Option<Uplink> {
    let uplink = |(iface, c): &(String, Candidate)| Uplink {
        iface: iface.clone(),
        gateway: IpAddr::V4(c.router),
    };
    if let Some(c) = cands.iter().find(|(_, c)| !c.scoped) {
        return Some(uplink(c));
    }
    if let Some(prev) = previous
        && let Some(c) = cands.iter().find(|c| uplink(c) == *prev)
    {
        return Some(uplink(c));
    }
    cands.iter().min_by_key(|(_, c)| c.index).map(uplink)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn net(s: &str) -> IpNet {
        s.parse().unwrap()
    }

    #[test]
    fn header_matches_libc() {
        assert_eq!(std::mem::size_of::<libc::rt_msghdr>(), HDR);
    }

    #[test]
    fn build_then_parse() {
        let sas = vec![
            (RTAX_NETMASK, sockaddr::mask(&net("10.0.0.0/8"))),
            (RTAX_DST, sockaddr::inet("10.0.0.0".parse().unwrap())),
            (RTAX_GATEWAY, sockaddr::link(9)),
        ];
        let b = build(libc::RTM_ADD, libc::RTF_UP | libc::RTF_STATIC, 42, &sas);
        assert_eq!(b.len(), HDR + 16 + 20 + 16);
        let (msg, len) = parse(&b).expect("parses");
        assert_eq!(len, b.len());
        assert_eq!(i32::from(msg.kind), libc::RTM_ADD);
        assert_eq!(msg.seq, 42);
        assert_eq!(
            msg.sa(RTAX_DST),
            Some(Sa::Inet("10.0.0.0".parse().unwrap()))
        );
        assert_eq!(msg.sa(RTAX_GATEWAY), Some(Sa::Link { index: 9 }));
        assert_eq!(
            sockaddr::mask_prefix(msg.sas[RTAX_NETMASK].as_deref().unwrap(), false),
            8
        );
        assert!(parse(&b[..HDR - 1]).is_none());
    }

    #[test]
    fn default_route_splits_in_halves() {
        assert_eq!(
            halves(net("0.0.0.0/0")),
            vec![net("0.0.0.0/1"), net("128.0.0.0/1")]
        );
        assert_eq!(halves(net("::/0")), vec![net("::/1"), net("8000::/1")]);
        assert_eq!(halves(net("10.1.2.3/16")), vec![net("10.1.0.0/16")]);
    }

    #[test]
    fn exact_match_only() {
        let reply = |dst: &str, mask: Option<&str>, flags| {
            let mut m = Msg {
                flags,
                ..Default::default()
            };
            m.sas[RTAX_DST] = Some(sockaddr::inet(dst.parse().unwrap()));
            m.sas[RTAX_NETMASK] = mask.map(|n| sockaddr::mask(&net(n)));
            m
        };
        assert!(exact(
            &reply("10.0.0.0", Some("10.0.0.0/8"), 0),
            net("10.0.0.0/8")
        ));
        assert!(!exact(
            &reply("10.0.0.0", Some("10.0.0.0/16"), 0),
            net("10.0.0.0/8")
        ));
        // Best match for a host lookup is a net route: not the host.
        assert!(!exact(&reply("0.0.0.0", None, 0), net("192.0.2.10/32")));
        assert!(exact(
            &reply("192.0.2.10", None, libc::RTF_HOST),
            net("192.0.2.10/32")
        ));
        assert!(!exact(
            &reply("192.0.2.10", None, libc::RTF_HOST),
            net("192.0.2.10/31")
        ));
    }

    #[test]
    fn default_route_candidates() {
        let mut m = Msg {
            flags: libc::RTF_UP | libc::RTF_GATEWAY | libc::RTF_IFSCOPE,
            index: 4,
            ..Default::default()
        };
        m.sas[RTAX_DST] = Some(sockaddr::inet("0.0.0.0".parse().unwrap()));
        m.sas[RTAX_NETMASK] = Some(vec![0, 0, 0, 0]);
        m.sas[RTAX_GATEWAY] = Some(sockaddr::inet("192.168.1.1".parse().unwrap()));
        assert_eq!(
            candidate(&m),
            Some(Candidate {
                index: 4,
                router: "192.168.1.1".parse().unwrap(),
                scoped: true
            })
        );
        m.sas[RTAX_NETMASK] = Some(sockaddr::mask(&net("0.0.0.0/1")));
        assert_eq!(candidate(&m), None, "a /1 half is not a default route");
        m.sas[RTAX_NETMASK] = None;
        m.sas[RTAX_GATEWAY] = Some(sockaddr::link(4));
        assert_eq!(
            candidate(&m),
            None,
            "link gateway: no router to pin through"
        );
    }

    /// B58: beside the pin the kernel keeps a scoped ARP entry (Gateway on
    /// the uplink subnet) or a scoped clone through the router; only the
    /// static unscoped route through our router on our interface is ours.
    #[test]
    fn own_route_is_the_unscoped_pin() {
        let gw = net("192.0.2.10/32");
        let router: IpAddr = "192.0.2.1".parse().unwrap();
        let msg = |flags, index, via: Vec<u8>| {
            let mut m = Msg {
                flags,
                index,
                ..Default::default()
            };
            m.sas[RTAX_DST] = Some(sockaddr::inet(gw.addr()));
            m.sas[RTAX_GATEWAY] = Some(via);
            m
        };
        let host = libc::RTF_UP | libc::RTF_HOST;
        let pin = msg(
            host | libc::RTF_GATEWAY | libc::RTF_STATIC,
            6,
            sockaddr::inet(router),
        );
        assert!(is_own(&pin, gw, router, 6));
        assert!(!is_own(&pin, gw, router, 7), "other interface");
        assert!(
            !is_own(&pin, gw, "192.0.2.2".parse().unwrap(), 6),
            "other router"
        );
        assert!(!is_own(&pin, net("192.0.2.11/32"), router, 6), "other host");
        let arp = msg(
            host | libc::RTF_LLINFO | libc::RTF_WASCLONED | libc::RTF_IFSCOPE,
            6,
            sockaddr::link(6),
        );
        assert!(!is_own(&arp, gw, router, 6), "scoped ARP entry");
        let scoped = msg(
            host | libc::RTF_GATEWAY | libc::RTF_STATIC | libc::RTF_IFSCOPE,
            6,
            sockaddr::inet(router),
        );
        assert!(
            !is_own(&scoped, gw, router, 6),
            "scoped route via the router"
        );
        let clone = msg(
            host | libc::RTF_GATEWAY | libc::RTF_WASCLONED,
            6,
            sockaddr::inet(router),
        );
        assert!(!is_own(&clone, gw, router, 6), "clone, not static");
    }

    #[test]
    fn uplink_choice() {
        let c = |iface: &str, index, router: &str, scoped| {
            (
                iface.to_owned(),
                Candidate {
                    index,
                    router: router.parse().unwrap(),
                    scoped,
                },
            )
        };
        let wifi = c("en0", 6, "192.168.1.1", true);
        let eth = c("en7", 12, "10.0.0.1", true);
        let up = |(iface, cand): &(String, Candidate)| Uplink {
            iface: iface.clone(),
            gateway: IpAddr::V4(cand.router),
        };
        assert_eq!(choose(&[], None), None);
        // All scoped (a Full tunnel holds OverridePrimary): lowest index.
        assert_eq!(choose(&[eth.clone(), wifi.clone()], None), Some(up(&wifi)));
        // Sticky: the previous uplink stays while it is a candidate.
        assert_eq!(
            choose(&[wifi.clone(), eth.clone()], Some(&up(&eth))),
            Some(up(&eth))
        );
        // Unscoped wins over sticky.
        let eth_primary = c("en7", 12, "10.0.0.1", false);
        assert_eq!(
            choose(&[wifi.clone(), eth_primary.clone()], Some(&up(&wifi))),
            Some(up(&eth_primary))
        );
    }
}
