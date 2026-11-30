//! utun by kernel control socket. The Daemon only picks a free unit; the
//! Engine opens it and owns it (§C.engine "Daemon picks N", §C.arch T18).

use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

const CONTROL: &[u8] = b"com.apple.net.utun_control";
const SOCKADDR_CTL_LEN: usize = 32;
const MAX_UNIT: u32 = 255;

/// Opens `utunN` and holds it: the interface lives while the fd does.
/// What an Engine does with the name `create_tun` returned.
pub fn open_utun(name: &str) -> io::Result<OwnedFd> {
    let unit = name
        .strip_prefix("utun")
        .and_then(|n| n.parse::<u32>().ok())
        .filter(|n| *n <= MAX_UNIT)
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("not a utun name: {name}"),
            )
        })?;
    open_unit(unit)
}

fn open_unit(n: u32) -> io::Result<OwnedFd> {
    // SAFETY: plain socket(2); owned right below.
    let fd = unsafe { libc::socket(libc::PF_SYSTEM, libc::SOCK_DGRAM, libc::SYSPROTO_CONTROL) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `fd` is fresh and owned by nobody else.
    let fd = unsafe { OwnedFd::from_raw_fd(fd) };
    let mut info = [0u8; 4 + libc::MAX_KCTL_NAME];
    info[4..4 + CONTROL.len()].copy_from_slice(CONTROL);
    // SAFETY: `info` has the size and layout of `struct ctl_info` (CTLIOCGINFO encodes 100).
    if unsafe { libc::ioctl(fd.as_raw_fd(), libc::CTLIOCGINFO, info.as_mut_ptr()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    let addr = sockaddr_ctl(
        u32::from_ne_bytes(info[..4].try_into().expect("4 bytes")),
        n + 1,
    );
    // SAFETY: `addr` is a complete `sockaddr_ctl` of the length given.
    let rc = unsafe {
        libc::connect(
            fd.as_raw_fd(),
            addr.as_ptr().cast(),
            SOCKADDR_CTL_LEN as libc::socklen_t,
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(fd)
}

/// `sockaddr_ctl`; `sc_unit` = utun number + 1 (0 lets the kernel pick).
fn sockaddr_ctl(id: u32, unit: u32) -> [u8; SOCKADDR_CTL_LEN] {
    let mut b = [0u8; SOCKADDR_CTL_LEN];
    b[0] = SOCKADDR_CTL_LEN as u8;
    b[1] = libc::AF_SYSTEM as u8;
    b[2..4].copy_from_slice(&(libc::AF_SYS_CONTROL as u16).to_ne_bytes());
    b[4..8].copy_from_slice(&id.to_ne_bytes());
    b[8..12].copy_from_slice(&unit.to_ne_bytes());
    b
}

/// Lowest utun not `taken` (reserved or present) that the kernel also
/// lets us open. The probe fd closes at once, so the unit is free again
/// for the Engine; the caller reserves the name.
pub(crate) fn pick(taken: impl Fn(&str) -> bool) -> io::Result<String> {
    for n in 0..=MAX_UNIT {
        let name = format!("utun{n}");
        if taken(&name) {
            continue;
        }
        match open_unit(n) {
            Ok(_probe) => return Ok(name),
            Err(e) if e.raw_os_error() == Some(libc::EBUSY) => continue,
            Err(e) => return Err(e),
        }
    }
    Err(io::Error::other("no free utun unit"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sockaddr_ctl_matches_libc() {
        assert_eq!(std::mem::size_of::<libc::sockaddr_ctl>(), SOCKADDR_CTL_LEN);
        assert_eq!(std::mem::size_of::<libc::ctl_info>(), 100);
        let b = sockaddr_ctl(0x1234, 8);
        assert_eq!((b[0], b[1]), (32, 32));
        assert_eq!(u32::from_ne_bytes(b[8..12].try_into().unwrap()), 8);
    }

    #[test]
    fn open_refuses_other_names() {
        for bad in ["tun0", "utun", "utunx", "utun256"] {
            assert_eq!(
                open_utun(bad).unwrap_err().kind(),
                io::ErrorKind::InvalidInput,
                "{bad}"
            );
        }
    }
}
