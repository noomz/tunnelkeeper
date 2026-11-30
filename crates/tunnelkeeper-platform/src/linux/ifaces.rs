//! Interface list by `getifaddrs` (§C.arch T19).

use std::ffi::{CStr, CString};
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use ipnet::IpNet;

/// One interface as `getifaddrs` lists it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Iface {
    pub name: String,
    pub flags: u32,
    pub addrs: Vec<IpNet>,
}

impl Iface {
    /// Up, not loopback, not point-to-point (tun, wireguard, ppp: VPNs, ours or not).
    pub(crate) fn physical(&self) -> bool {
        let f = self.flags as i32;
        f & libc::IFF_UP != 0 && f & (libc::IFF_LOOPBACK | libc::IFF_POINTOPOINT) == 0
    }
}

/// Interface index, None when it does not exist.
pub(crate) fn index(iface: &str) -> Option<u32> {
    let name = CString::new(iface).ok()?;
    // SAFETY: `name` is NUL-terminated and outlives the call.
    let i = unsafe { libc::if_nametoindex(name.as_ptr()) };
    (i != 0).then_some(i)
}

/// Address of a sockaddr, None for families other than inet/inet6.
fn ip(sa: *const libc::sockaddr) -> Option<IpAddr> {
    if sa.is_null() {
        return None;
    }
    // SAFETY: getifaddrs hands out valid sockaddrs sized for their family.
    unsafe {
        match i32::from((*sa).sa_family) {
            libc::AF_INET => {
                let sin = &*sa.cast::<libc::sockaddr_in>();
                Some(IpAddr::V4(Ipv4Addr::from(u32::from_be(
                    sin.sin_addr.s_addr,
                ))))
            }
            libc::AF_INET6 => {
                let sin6 = &*sa.cast::<libc::sockaddr_in6>();
                Some(IpAddr::V6(Ipv6Addr::from(sin6.sin6_addr.s6_addr)))
            }
            _ => None,
        }
    }
}

fn prefix(mask: Option<IpAddr>) -> u8 {
    match mask {
        Some(IpAddr::V4(m)) => u32::from(m).count_ones() as u8,
        Some(IpAddr::V6(m)) => u128::from(m).count_ones() as u8,
        None => 0,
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
        if let Some(addr) = ip(ifa.ifa_addr)
            && let Ok(net) = IpNet::new(addr, prefix(ip(ifa.ifa_netmask)))
        {
            out[idx].addrs.push(net);
        }
    }
    // SAFETY: `head` came from getifaddrs and is freed once.
    unsafe { libc::freeifaddrs(head) };
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn loopback_listed_not_physical() {
        let ifaces = list().unwrap();
        let lo = ifaces.iter().find(|i| i.name == "lo").expect("lo");
        assert!(!lo.physical());
        assert_eq!(index("lo"), Some(1));
        assert_eq!(index("no-such-if0"), None);
    }
}
