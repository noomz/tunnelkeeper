//! Byte packing of the BSD sockaddrs that ride routing-socket messages and
//! interface ioctls. Pure code: no syscalls, tested on its own.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use ipnet::IpNet;

pub(crate) const SIN_LEN: usize = 16;
pub(crate) const SIN6_LEN: usize = 28;
pub(crate) const SDL_LEN: usize = 20;

const AF_INET: u8 = libc::AF_INET as u8;
const AF_INET6: u8 = libc::AF_INET6 as u8;
const AF_LINK: u8 = libc::AF_LINK as u8;

/// Darwin pads each sockaddr in a routing message to a multiple of 4;
/// a zero-length one still takes 4 bytes.
pub(crate) fn roundup(len: usize) -> usize {
    if len == 0 { 4 } else { (len + 3) & !3 }
}

/// `sockaddr_in` / `sockaddr_in6` for `ip`, port 0.
pub(crate) fn inet(ip: IpAddr) -> Vec<u8> {
    match ip {
        IpAddr::V4(v4) => {
            let mut b = vec![0; SIN_LEN];
            b[0] = SIN_LEN as u8;
            b[1] = AF_INET;
            b[4..8].copy_from_slice(&v4.octets());
            b
        }
        IpAddr::V6(v6) => {
            let mut b = vec![0; SIN6_LEN];
            b[0] = SIN6_LEN as u8;
            b[1] = AF_INET6;
            b[8..24].copy_from_slice(&v6.octets());
            b
        }
    }
}

/// The netmask of `net` as a sockaddr of its family.
pub(crate) fn mask(net: &IpNet) -> Vec<u8> {
    inet(net.netmask())
}

/// `sockaddr_dl` naming an interface by index only.
pub(crate) fn link(index: u16) -> Vec<u8> {
    let mut b = vec![0; SDL_LEN];
    b[0] = SDL_LEN as u8;
    b[1] = AF_LINK;
    b[2..4].copy_from_slice(&index.to_ne_bytes());
    b
}

/// What a sockaddr in a kernel reply holds, as far as we need it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Sa {
    Inet(IpAddr),
    Link { index: u16 },
    Other,
}

/// Reads one sockaddr. Short or unknown ones come back as `Other`.
pub(crate) fn parse(b: &[u8]) -> Sa {
    let len = b.first().map_or(0, |l| usize::from(*l)).min(b.len());
    let b = &b[..len];
    match b.get(1).copied() {
        Some(AF_INET) if len >= 8 => {
            let o: [u8; 4] = b[4..8].try_into().expect("4 bytes");
            Sa::Inet(IpAddr::V4(Ipv4Addr::from(o)))
        }
        Some(AF_INET6) if len >= 24 => {
            let o: [u8; 16] = b[8..24].try_into().expect("16 bytes");
            Sa::Inet(IpAddr::V6(Ipv6Addr::from(o)))
        }
        Some(AF_LINK) if len >= 4 => Sa::Link {
            index: u16::from_ne_bytes([b[2], b[3]]),
        },
        _ => Sa::Other,
    }
}

/// Prefix length of a netmask sockaddr. The kernel trims trailing zero
/// bytes and may leave the family unset, so read the bytes the length covers.
pub(crate) fn mask_prefix(b: &[u8], v6: bool) -> u8 {
    let len = b.first().map_or(0, |l| usize::from(*l)).min(b.len());
    let (start, width) = if v6 { (8, 16) } else { (4, 4) };
    let end = len.min(start + width);
    let ones: u32 = b
        .get(start..end)
        .unwrap_or(&[])
        .iter()
        .map(|byte| byte.count_ones())
        .sum();
    ones as u8
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sizes_match_libc() {
        assert_eq!(std::mem::size_of::<libc::sockaddr_in>(), SIN_LEN);
        assert_eq!(std::mem::size_of::<libc::sockaddr_in6>(), SIN6_LEN);
        assert_eq!(std::mem::size_of::<libc::sockaddr_dl>(), SDL_LEN);
    }

    #[test]
    fn roundup_pads_to_four() {
        assert_eq!(
            [0, 1, 4, 5, 16, 20, 28].map(roundup),
            [4, 4, 4, 8, 16, 20, 28]
        );
    }

    #[test]
    fn inet_round_trips() {
        for ip in ["198.18.0.7", "2001:db8::9"] {
            let ip: IpAddr = ip.parse().unwrap();
            assert_eq!(parse(&inet(ip)), Sa::Inet(ip));
        }
        assert_eq!(parse(&link(7)), Sa::Link { index: 7 });
        assert_eq!(parse(&[]), Sa::Other);
        assert_eq!(parse(&[3, AF_INET, 0]), Sa::Other);
    }

    #[test]
    fn mask_prefix_reads_trimmed_masks() {
        let net: IpNet = "10.1.0.0/17".parse().unwrap();
        assert_eq!(mask_prefix(&mask(&net), false), 17);
        let net: IpNet = "2001:db8::/33".parse().unwrap();
        assert_eq!(mask_prefix(&mask(&net), true), 33);
        // Default route mask as the kernel dumps it: length 0.
        assert_eq!(mask_prefix(&[0, 0, 0, 0], false), 0);
        // Trimmed /8: length 5, family unset.
        assert_eq!(mask_prefix(&[5, 0, 0, 0, 0xff], false), 8);
    }
}
