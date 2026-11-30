//! The Tunnel's tun (§C.arch T19): the Daemon creates a persistent `tkN`
//! and the Engine attaches to it by name, so the device and its routes
//! outlive an Engine restart. Reverting deletes the link.

use std::ffi::CStr;
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

/// Name prefix of our devices; NetworkManager leaves `tk*` alone (packaged conf.d).
pub(crate) const PREFIX: &str = "tk";

const TUNSETIFF: libc::Ioctl = 0x4004_54ca as libc::Ioctl;
const TUNSETPERSIST: libc::Ioctl = 0x4004_54cb as libc::Ioctl;

#[repr(C)]
struct IfReq {
    name: [u8; libc::IFNAMSIZ],
    flags: libc::c_short,
    _pad: [u8; 22],
}

/// Creates a persistent tun named by the kernel from `tk%d` (lowest free).
pub(crate) fn create() -> io::Result<String> {
    // SAFETY: plain open of a NUL-terminated path; the fd is owned below.
    let fd = unsafe { libc::open(c"/dev/net/tun".as_ptr(), libc::O_RDWR | libc::O_CLOEXEC) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `fd` is a fresh fd nobody else owns.
    let fd = unsafe { OwnedFd::from_raw_fd(fd) };
    let mut req = IfReq {
        name: [0; libc::IFNAMSIZ],
        flags: (libc::IFF_TUN | libc::IFF_NO_PI) as libc::c_short,
        _pad: [0; 22],
    };
    let template = format!("{PREFIX}%d");
    req.name[..template.len()].copy_from_slice(template.as_bytes());
    // SAFETY: `req` is an ifreq-sized buffer the kernel reads and fills.
    if unsafe { libc::ioctl(fd.as_raw_fd(), TUNSETIFF, &mut req) } < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: TUNSETPERSIST takes its flag by value.
    if unsafe { libc::ioctl(fd.as_raw_fd(), TUNSETPERSIST, 1 as libc::c_ulong) } < 0 {
        return Err(io::Error::last_os_error());
    }
    let name = CStr::from_bytes_until_nul(&req.name)
        .map_err(|_| io::Error::other("tun name not terminated"))?
        .to_string_lossy()
        .into_owned();
    Ok(name)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ifreq_is_kernel_size() {
        assert_eq!(std::mem::size_of::<IfReq>(), 40);
    }

    /// The NetworkManager file we ship matches the names we create.
    #[test]
    fn nm_unmanaged_file_matches_prefix() {
        let conf = include_str!("../../linux/90-tunnelkeeper-unmanaged.conf");
        let line = format!("unmanaged-devices=interface-name:{PREFIX}*");
        assert!(conf.lines().any(|l| l.trim() == line), "{conf}");
        assert!(conf.lines().any(|l| l.trim() == "[keyfile]"), "{conf}");
    }
}
