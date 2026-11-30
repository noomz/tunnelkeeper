//! Interface addresses by ioctl, interface list by `getifaddrs` (§C.arch T18).

use std::ffi::CStr;
use std::io;
use std::net::IpAddr;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

use ipnet::IpNet;

use super::sockaddr::{self, SIN6_LEN, Sa};
use crate::{Address, PlatformError};

type Result<T> = std::result::Result<T, PlatformError>;

const IFNAMSIZ: usize = libc::IFNAMSIZ;
const IFREQ_LEN: usize = 32;
const IFALIASREQ_LEN: usize = 64;
const IN6_ALIASREQ_LEN: usize = 128;
const IN6_IFREQ_LEN: usize = 288;
const ND6_INFINITE_LIFETIME: u32 = 0xffff_ffff;

const fn ioc(dir: u32, num: u32, len: usize) -> libc::c_ulong {
    (dir | ((len as u32 & 0x1fff) << 16) | ((b'i' as u32) << 8) | num) as libc::c_ulong
}
const IOC_IN: u32 = 0x8000_0000;
const IOC_INOUT: u32 = 0xc000_0000;
pub(crate) const SIOCSIFFLAGS: libc::c_ulong = ioc(IOC_IN, 16, IFREQ_LEN);
pub(crate) const SIOCGIFFLAGS: libc::c_ulong = ioc(IOC_INOUT, 17, IFREQ_LEN);
pub(crate) const SIOCDIFADDR: libc::c_ulong = ioc(IOC_IN, 25, IFREQ_LEN);
pub(crate) const SIOCAIFADDR: libc::c_ulong = ioc(IOC_IN, 26, IFALIASREQ_LEN);
pub(crate) const SIOCDIFADDR_IN6: libc::c_ulong = ioc(IOC_IN, 25, IN6_IFREQ_LEN);
pub(crate) const SIOCAIFADDR_IN6: libc::c_ulong = ioc(IOC_IN, 26, IN6_ALIASREQ_LEN);

/// One interface as `getifaddrs` lists it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Iface {
    pub name: String,
    pub flags: u32,
    pub addrs: Vec<IpNet>,
}

impl Iface {
    /// Up, not loopback, not point-to-point (utun, ipsec, ppp: VPNs, ours or not).
    pub(crate) fn physical(&self) -> bool {
        let f = self.flags as i32;
        f & libc::IFF_UP != 0 && f & (libc::IFF_LOOPBACK | libc::IFF_POINTOPOINT) == 0
    }
}

pub(crate) fn list() -> io::Result<Vec<Iface>> {
    let mut head: *mut libc::ifaddrs = std::ptr::null_mut();
    // SAFETY: getifaddrs fills `head`; freed below with freeifaddrs.
    if unsafe { libc::getifaddrs(&mut head) } != 0 {
        return Err(io::Error::last_os_error());
    }
    let mut out: Vec<Iface> = Vec::new();
    let mut cur = head;
    while !cur.is_null() {
        // SAFETY: `cur` is a node of the list getifaddrs returned, alive until freeifaddrs.
        let ifa = unsafe { &*cur };
        cur = ifa.ifa_next;
        // SAFETY: `ifa_name` is a NUL-terminated string owned by the list.
        let name = unsafe { CStr::from_ptr(ifa.ifa_name) }
            .to_string_lossy()
            .into_owned();
        let idx = match out.iter().position(|i| i.name == name) {
            Some(i) => i,
            None => {
                out.push(Iface {
                    name,
                    flags: ifa.ifa_flags,
                    addrs: Vec::new(),
                });
                out.len() - 1
            }
        };
        let addr = sa_bytes(ifa.ifa_addr);
        if let Sa::Inet(ip) = sockaddr::parse(&addr) {
            let prefix = sockaddr::mask_prefix(&sa_bytes(ifa.ifa_netmask), ip.is_ipv6());
            if let Ok(net) = IpNet::new(ip, prefix) {
                out[idx].addrs.push(net);
            }
        }
    }
    // SAFETY: `head` came from getifaddrs; nothing borrowed from it survives.
    unsafe { libc::freeifaddrs(head) };
    Ok(out)
}

/// Copies a kernel sockaddr (length in its first byte) into a Vec.
fn sa_bytes(sa: *const libc::sockaddr) -> Vec<u8> {
    if sa.is_null() {
        return Vec::new();
    }
    // SAFETY: a non-null sockaddr from getifaddrs holds at least `sa_len` bytes.
    unsafe {
        let len = usize::from((*sa).sa_len);
        std::slice::from_raw_parts(sa.cast::<u8>(), len).to_vec()
    }
}

fn name_field(iface: &str) -> Result<[u8; IFNAMSIZ]> {
    let mut b = [0u8; IFNAMSIZ];
    if iface.len() >= IFNAMSIZ || iface.contains('\0') {
        return Err(PlatformError::NoSuchInterface(iface.into()));
    }
    b[..iface.len()].copy_from_slice(iface.as_bytes());
    Ok(b)
}

fn put(b: &mut [u8], at: usize, sa: &[u8]) {
    b[at..at + sa.len()].copy_from_slice(sa);
}

/// `ifaliasreq` (IPv4): address, destination (peer, or own address on a
/// point-to-point utun), mask.
pub(crate) fn aliasreq_v4(a: &Address) -> Result<Vec<u8>> {
    let mut b = vec![0u8; IFALIASREQ_LEN];
    b[..IFNAMSIZ].copy_from_slice(&name_field(&a.iface)?);
    put(&mut b, 16, &sockaddr::inet(a.addr.addr()));
    put(&mut b, 32, &sockaddr::inet(a.peer.unwrap_or(a.addr.addr())));
    put(&mut b, 48, &sockaddr::mask(&a.addr));
    Ok(b)
}

/// `in6_aliasreq`: address, optional peer, prefix mask, infinite lifetimes.
pub(crate) fn aliasreq_v6(a: &Address) -> Result<Vec<u8>> {
    let mut b = vec![0u8; IN6_ALIASREQ_LEN];
    b[..IFNAMSIZ].copy_from_slice(&name_field(&a.iface)?);
    put(&mut b, 16, &sockaddr::inet(a.addr.addr()));
    if let Some(peer) = a.peer {
        put(&mut b, 16 + SIN6_LEN, &sockaddr::inet(peer));
    }
    put(&mut b, 16 + 2 * SIN6_LEN, &sockaddr::mask(&a.addr));
    // flags (4) at 100, then in6_addrlifetime: expire, preferred (time_t), vltime, pltime.
    b[120..124].copy_from_slice(&ND6_INFINITE_LIFETIME.to_ne_bytes());
    b[124..128].copy_from_slice(&ND6_INFINITE_LIFETIME.to_ne_bytes());
    Ok(b)
}

/// `ifreq` / `in6_ifreq` naming one address, for removal.
pub(crate) fn ifreq_addr(a: &Address) -> Result<Vec<u8>> {
    let len = if a.addr.addr().is_ipv6() {
        IN6_IFREQ_LEN
    } else {
        IFREQ_LEN
    };
    let mut b = vec![0u8; len];
    b[..IFNAMSIZ].copy_from_slice(&name_field(&a.iface)?);
    put(&mut b, 16, &sockaddr::inet(a.addr.addr()));
    Ok(b)
}

fn dgram(v6: bool) -> io::Result<OwnedFd> {
    let af = if v6 { libc::AF_INET6 } else { libc::AF_INET };
    // SAFETY: plain socket(2); owned right below.
    let fd = unsafe { libc::socket(af, libc::SOCK_DGRAM, 0) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `fd` is fresh and owned by nobody else.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

fn ioctl(fd: &OwnedFd, req: libc::c_ulong, buf: &mut [u8]) -> io::Result<()> {
    // SAFETY: `buf` is at least as long as the struct `req` encodes (sizes
    // pinned by tests), and writable for INOUT requests.
    if unsafe { libc::ioctl(fd.as_raw_fd(), req, buf.as_mut_ptr()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn has(a: &Address) -> io::Result<bool> {
    Ok(list()?
        .iter()
        .any(|i| i.name == a.iface && i.addrs.iter().any(|n| n.addr() == a.addr.addr())))
}

pub(crate) fn add(a: &Address) -> Result<()> {
    let os = |what: &str, e: io::Error| {
        PlatformError::Os(format!("{what} {} on {}: {e}", a.addr, a.iface))
    };
    if super::index(&a.iface).is_none() {
        return Err(PlatformError::NoSuchInterface(a.iface.clone()));
    }
    if has(a).map_err(|e| os("list", e))? {
        return Err(PlatformError::AlreadyExists(format!(
            "address {} on {}",
            a.addr, a.iface
        )));
    }
    let v6 = a.addr.addr().is_ipv6();
    let fd = dgram(v6).map_err(|e| os("socket", e))?;
    let (req, mut buf) = if v6 {
        (SIOCAIFADDR_IN6, aliasreq_v6(a)?)
    } else {
        (SIOCAIFADDR, aliasreq_v4(a)?)
    };
    ioctl(&fd, req, &mut buf).map_err(|e| os("add", e))?;
    set_up(&fd, &a.iface).map_err(|e| os("up", e))
}

fn set_up(fd: &OwnedFd, iface: &str) -> io::Result<()> {
    let mut b = vec![0u8; IFREQ_LEN];
    b[..IFNAMSIZ].copy_from_slice(&name_field(iface).map_err(|e| io::Error::other(e.to_string()))?);
    ioctl(fd, SIOCGIFFLAGS, &mut b)?;
    let flags = i16::from_ne_bytes([b[16], b[17]]);
    if i32::from(flags) & libc::IFF_UP != 0 {
        return Ok(());
    }
    b[16..18].copy_from_slice(&(flags | libc::IFF_UP as i16).to_ne_bytes());
    ioctl(fd, SIOCSIFFLAGS, &mut b)
}

pub(crate) fn remove(a: &Address) -> Result<()> {
    let os = |e: io::Error| PlatformError::Os(format!("remove {} on {}: {e}", a.addr, a.iface));
    if super::index(&a.iface).is_none() || !has(a).map_err(os)? {
        return Ok(());
    }
    let v6 = a.addr.addr().is_ipv6();
    let fd = dgram(v6).map_err(os)?;
    let mut buf = ifreq_addr(a)?;
    let req = if v6 { SIOCDIFADDR_IN6 } else { SIOCDIFADDR };
    match ioctl(&fd, req, &mut buf) {
        Ok(()) => Ok(()),
        Err(e) if matches!(e.raw_os_error(), Some(libc::EADDRNOTAVAIL | libc::ENXIO)) => Ok(()),
        Err(e) => Err(os(e)),
    }
}

/// Gives `iface` IPv6 (link-local `fe80::1/64`) when it has none, so the
/// kernel takes inet6 routes into it (B8). Not journalled: the address
/// dies with the utun.
pub(crate) fn attach_ipv6(iface: &str) -> Result<()> {
    let has_v6 = list()
        .map_err(|e| PlatformError::Os(format!("list {iface}: {e}")))?
        .iter()
        .any(|i| i.name == iface && i.addrs.iter().any(|n| n.addr().is_ipv6()));
    if has_v6 {
        return Ok(());
    }
    let link_local = Address {
        iface: iface.to_owned(),
        addr: "fe80::1/64".parse().expect("net"),
        peer: None,
    };
    match add(&link_local) {
        Ok(()) | Err(PlatformError::AlreadyExists(_)) => Ok(()),
        Err(e) => Err(e),
    }
}

/// IPv4 / IPv6 addresses on `iface` (DNS service `Addresses`).
pub(crate) fn addrs_of(iface: &str) -> io::Result<Vec<IpAddr>> {
    Ok(list()?
        .into_iter()
        .filter(|i| i.name == iface)
        .flat_map(|i| i.addrs)
        .map(|n| n.addr())
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ioctl_numbers_match_darwin() {
        assert_eq!(std::mem::size_of::<libc::ifreq>(), IFREQ_LEN);
        assert_eq!(std::mem::size_of::<libc::ifaliasreq>(), IFALIASREQ_LEN);
        assert_eq!(std::mem::size_of::<libc::in6_ifreq>(), IN6_IFREQ_LEN);
        assert_eq!(SIOCSIFFLAGS, 0x8020_6910);
        assert_eq!(SIOCGIFFLAGS, 0xc020_6911);
        assert_eq!(SIOCDIFADDR, 0x8020_6919);
        assert_eq!(SIOCAIFADDR, 0x8040_691a);
        assert_eq!(SIOCDIFADDR_IN6, 0x8120_6919);
        assert_eq!(SIOCAIFADDR_IN6, 0x8080_691a);
    }

    fn addr(iface: &str, net: &str) -> Address {
        Address {
            iface: iface.into(),
            addr: net.parse().unwrap(),
            peer: None,
        }
    }

    #[test]
    fn aliasreq_layouts() {
        let b = aliasreq_v4(&addr("utun7", "10.8.0.2/24")).unwrap();
        assert_eq!(&b[..6], b"utun7\0");
        assert_eq!(
            sockaddr::parse(&b[16..32]),
            Sa::Inet("10.8.0.2".parse().unwrap())
        );
        assert_eq!(
            sockaddr::parse(&b[32..48]),
            Sa::Inet("10.8.0.2".parse().unwrap()),
            "p2p dst = self"
        );
        assert_eq!(sockaddr::mask_prefix(&b[48..64], false), 24);

        let b = aliasreq_v6(&addr("utun7", "fd00::2/64")).unwrap();
        assert_eq!(
            sockaddr::parse(&b[16..16 + SIN6_LEN]),
            Sa::Inet("fd00::2".parse().unwrap())
        );
        assert_eq!(b[16 + SIN6_LEN], 0, "no peer: empty dst");
        assert_eq!(sockaddr::mask_prefix(&b[72..100], true), 64);
        assert_eq!(&b[120..128], &[0xff; 8]);

        assert_eq!(
            ifreq_addr(&addr("utun7", "10.8.0.2/24")).unwrap().len(),
            IFREQ_LEN
        );
        assert_eq!(
            ifreq_addr(&addr("utun7", "fd00::2/64")).unwrap().len(),
            IN6_IFREQ_LEN
        );
        assert!(aliasreq_v4(&addr("a-name-too-long-for-ifnamsiz", "10.0.0.1/32")).is_err());
    }

    #[test]
    fn lists_loopback() {
        let lo = list()
            .unwrap()
            .into_iter()
            .find(|i| i.name == "lo0")
            .expect("lo0");
        assert!(!lo.physical());
        assert!(lo.addrs.contains(&"127.0.0.1/8".parse().unwrap()));
    }
}
