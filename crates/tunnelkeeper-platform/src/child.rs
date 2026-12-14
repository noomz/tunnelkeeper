//! Extra fds for an Engine child (§C.arch T22): each parent fd appears in the
//! child at a fixed number ≥ 3, without CLOEXEC; nothing else leaks.

use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::process::CommandExt;
use std::process::Command;

/// Complete macOS `libsystem_trace` (`os_log`) one-time initialization before
/// `Command` falls back to `fork()` (`pre_exec` or `uid`/`gid`). Calling
/// `fork()` while another thread is lazily initializing `os_log` (triggered on
/// first use by `Security`, `Foundation`, `SystemConfiguration`, etc.) causes
/// `libSystem_atfork_child()` to terminate the child with `SIGKILL` (T45).
/// Calling `os_log_type_enabled(OS_LOG_DEFAULT, OS_LOG_TYPE_INFO)` either
/// finishes that `dispatch_once` init first or blocks until an in-flight init
/// finishes, without emitting a log entry.
#[cfg(target_os = "macos")]
fn ensure_os_log_initialized() {
    use std::ffi::c_void;
    use std::sync::Once;

    const OS_LOG_TYPE_INFO: u8 = 0x01;
    unsafe extern "C" {
        static _os_log_default: c_void;
        fn os_log_type_enabled(oslog: *const c_void, kind: u8) -> bool;
    }

    static INIT: Once = Once::new();
    INIT.call_once(|| {
        // SAFETY: `_os_log_default` is libSystem's global `OS_LOG_DEFAULT`
        // object (macOS 10.12+); `os_log_type_enabled` is thread-safe and pure.
        let _ = unsafe { os_log_type_enabled(&raw const _os_log_default, OS_LOG_TYPE_INFO) };
    });
}

/// Map `fds` into `cmd`'s child: `(fd, n)` → fd `n` in the child. Targets
/// must be distinct and ≥ 3 (0–2 are stdio). The fds are kept by `cmd` and
/// closed in the parent when it drops.
pub fn map_fds(cmd: &mut Command, fds: Vec<(OwnedFd, RawFd)>) -> io::Result<()> {
    // Run even when `fds` is empty: `launcher` always calls `map_fds`, and
    // commands with `uid`/`gid` still fall back to `fork()` on macOS.
    #[cfg(target_os = "macos")]
    ensure_os_log_initialized();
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

    /// Regression for T45: on macOS, `map_fds` (`pre_exec`) forces `fork()`,
    /// which races with first-time `libsystem_trace` (`os_log`) init inside
    /// Apple frameworks (`Security`, `Foundation`, `SystemConfiguration`) and
    /// SIGKILLs the child inside `libSystem_atfork_child()`.
    #[cfg(target_os = "macos")]
    #[test]
    fn map_fds_survives_concurrent_os_log_init() {
        use std::path::Path;
        use std::sync::Arc;
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::time::Duration;

        const WORKER: &str = "TK_CHILD_OSLOG_RACE_WORKER";
        if let Ok(delay_us) = std::env::var(WORKER) {
            let delay: u64 = delay_us.parse().unwrap();
            let fd = file_with("ok\n");
            let ready = Arc::new(AtomicUsize::new(0));
            let r = ready.clone();
            let t = std::thread::spawn(move || {
                r.fetch_add(1, Ordering::AcqRel);
                while r.load(Ordering::Acquire) < 2 {
                    std::hint::spin_loop();
                }
                let _ = crate::codesign::verified_signer(Path::new("/nonexistent/tk"));
            });
            ready.fetch_add(1, Ordering::AcqRel);
            while ready.load(Ordering::Acquire) < 2 {
                std::hint::spin_loop();
            }
            if delay > 0 {
                std::thread::sleep(Duration::from_micros(delay));
            }
            let out = run("cat <&5", vec![(fd, 5)]);
            assert_eq!(out, "ok\n");
            t.join().unwrap();
            return;
        }

        let exe = std::env::current_exe().unwrap();
        for delay in [0, 50, 100, 150, 180, 200, 200, 200, 200, 200, 220, 250, 300] {
            let out = Command::new(&exe)
                .args([
                    "--exact",
                    "child::tests::map_fds_survives_concurrent_os_log_init",
                    "--test-threads=1",
                    "--nocapture",
                ])
                .env(WORKER, delay.to_string())
                .output()
                .unwrap();
            assert!(
                out.status.success(),
                "delay={delay}us failed:\nstdout={}\nstderr={}",
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr),
            );
        }
    }
}
