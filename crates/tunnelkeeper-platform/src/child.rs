//! Extra fds for an Engine child (§C.arch T22): each parent fd appears in the
//! child at a fixed number ≥ 3, without CLOEXEC; nothing else leaks.

use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::process::CommandExt;
use std::process::Command;

/// Map `fds` into `cmd`'s child: `(fd, n)` → fd `n` in the child. Targets
/// must be distinct and ≥ 3 (0–2 are stdio). The fds are kept by `cmd` and
/// closed in the parent when it drops.
pub fn map_fds(cmd: &mut Command, fds: Vec<(OwnedFd, RawFd)>) -> io::Result<()> {
    if fds.is_empty() {
        return Ok(());
    }
    let mut targets: Vec<RawFd> = fds.iter().map(|(_, n)| *n).collect();
    targets.sort_unstable();
    targets.dedup();
    if targets.len() != fds.len() || targets[0] < 3 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "child fd targets must be distinct and >= 3",
        ));
    }
    let above = targets[targets.len() - 1] + 1;
    // Move every source above every target first, so no dup2 in the child
    // overwrites a source not yet placed. The copies are CLOEXEC: only the
    // dup2 targets survive exec.
    let mut moved = Vec::with_capacity(fds.len());
    for (fd, target) in fds {
        // SAFETY: fcntl on an fd we own; returns a new fd or -1.
        let high = unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_DUPFD_CLOEXEC, above) };
        if high < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `high` is a fresh fd we now own.
        moved.push((unsafe { OwnedFd::from_raw_fd(high) }, target));
    }
    // SAFETY: the closure runs in the forked child before exec and calls only
    // dup2, which is async-signal-safe; it allocates nothing.
    unsafe {
        cmd.pre_exec(move || {
            for (fd, target) in &moved {
                if libc::dup2(fd.as_raw_fd(), *target) < 0 {
                    return Err(io::Error::last_os_error());
                }
            }
            Ok(())
        });
    }
    Ok(())
}

/// Write all of `bytes` to `fd`, an fd this process inherited open (the
/// `engine-hook` pipe, T25). Writes to the fd itself: re-opening
/// `/dev/fd/N` on Linux re-opens the pipe inode, which refuses a process
/// that dropped privileges (openconnect `-U`) with EACCES. The fd is not
/// closed.
pub fn write_inherited(fd: RawFd, bytes: &[u8]) -> io::Result<()> {
    // SAFETY: F_GETFD only reads the fd's flags; fails with EBADF if closed.
    if fd < 0 || unsafe { libc::fcntl(fd, libc::F_GETFD) } < 0 {
        return Err(io::Error::last_os_error());
    }
    let mut rest = bytes;
    while !rest.is_empty() {
        // SAFETY: write from a live slice to an open fd we do not own.
        let n = unsafe { libc::write(fd, rest.as_ptr().cast(), rest.len()) };
        if n < 0 {
            let e = io::Error::last_os_error();
            if e.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(e);
        }
        rest = &rest[n as usize..];
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs::File;
    use std::io::Write;

    fn file_with(text: &str) -> OwnedFd {
        let mut f = tempfile_in_tmp();
        f.write_all(text.as_bytes()).unwrap();
        let path = f.1.clone();
        drop(f);
        let fd = File::open(&path).unwrap().into();
        std::fs::remove_file(path).unwrap();
        fd
    }

    struct Tmp(File, std::path::PathBuf);
    impl Write for Tmp {
        fn write(&mut self, b: &[u8]) -> io::Result<usize> {
            self.0.write(b)
        }
        fn flush(&mut self) -> io::Result<()> {
            self.0.flush()
        }
    }
    fn tempfile_in_tmp() -> Tmp {
        static N: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
        let n = N.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!("tk-child-{}-{n}", std::process::id()));
        Tmp(File::create(&path).unwrap(), path)
    }

    fn run(script: &str, fds: Vec<(OwnedFd, RawFd)>) -> String {
        // bash: dash (/bin/sh on Ubuntu) refuses a redirect from a 2-digit fd.
        let mut cmd = Command::new("/bin/bash");
        cmd.arg("-c").arg(script);
        map_fds(&mut cmd, fds).unwrap();
        let out = cmd.output().unwrap();
        assert!(out.status.success(), "{out:?}");
        String::from_utf8(out.stdout).unwrap()
    }

    #[test]
    fn fds_reach_child_at_target_numbers() {
        let out = run(
            "cat <&5; cat <&7",
            vec![(file_with("five\n"), 5), (file_with("seven\n"), 7)],
        );
        assert_eq!(out, "five\nseven\n");
    }

    #[test]
    fn swapped_numbers_do_not_clobber() {
        let a = file_with("a\n");
        let b = file_with("b\n");
        let (na, nb) = (a.as_raw_fd(), b.as_raw_fd());
        // a goes to b's number and b to a's; both must arrive intact.
        let out = run(&format!("cat <&{nb}; cat <&{na}"), vec![(a, nb), (b, na)]);
        assert_eq!(out, "a\nb\n");
    }

    #[test]
    fn write_inherited_writes_without_owning() {
        let (mut r, w) = std::io::pipe().unwrap();
        let fd = w.as_raw_fd();
        write_inherited(fd, b"one ").unwrap();
        write_inherited(fd, b"two").unwrap();
        drop(w);
        let mut got = String::new();
        std::io::Read::read_to_string(&mut r, &mut got).unwrap();
        assert_eq!(got, "one two");
        assert!(write_inherited(-1, b"x").is_err());
    }

    #[test]
    fn stdio_and_duplicate_targets_refused() {
        let mut cmd = Command::new("/bin/true");
        assert!(map_fds(&mut cmd, vec![(file_with("x"), 2)]).is_err());
        assert!(map_fds(&mut cmd, vec![(file_with("x"), 4), (file_with("y"), 4)]).is_err());
    }
}
