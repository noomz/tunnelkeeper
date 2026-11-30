//! Network change watch (§C.arch T18): a thread reads a PF_ROUTE socket and
//! bumps the counter only when the uplink or a physical address changes,
//! so the Daemon's own utun routes and addresses never reset backoff.

use std::os::fd::AsRawFd;
use std::sync::Weak;
use std::time::Duration;

use super::Shared;

const QUIET: Duration = Duration::from_millis(300);
const REOPEN: Duration = Duration::from_secs(5);
/// Idle wake-up: lets the thread end once the Platform is dropped.
const IDLE: Duration = Duration::from_secs(60);

pub(crate) fn spawn(shared: Weak<Shared>) {
    let _ = std::thread::Builder::new()
        .name("tunnelkeeper-netwatch".into())
        .spawn(move || run(&shared));
}

fn run(shared: &Weak<Shared>) {
    let Some(mut last) = shared.upgrade().map(|s| s.fingerprint()) else {
        return;
    };
    let mut buf = vec![0u8; 4096];
    while shared.strong_count() > 0 {
        let Ok(fd) = super::route::socket() else {
            std::thread::sleep(REOPEN);
            continue;
        };
        loop {
            match wait(fd.as_raw_fd(), IDLE) {
                Wait::Ready => {}
                Wait::Idle if shared.strong_count() > 0 => continue,
                Wait::Idle => return,
                Wait::Failed => break,
            }
            // Drain until the socket stays quiet, then look once.
            while wait(fd.as_raw_fd(), QUIET) == Wait::Ready {
                if super::route::read(&fd, &mut buf).is_err() {
                    break;
                }
            }
            let Some(shared) = shared.upgrade() else {
                return;
            };
            let now = shared.fingerprint();
            if now != last {
                last = now;
                shared.changes.send_modify(|n| *n += 1);
            }
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
enum Wait {
    Ready,
    Idle,
    Failed,
}

fn wait(fd: i32, timeout: Duration) -> Wait {
    let mut p = libc::pollfd {
        fd,
        events: libc::POLLIN,
        revents: 0,
    };
    // SAFETY: one valid pollfd.
    match unsafe { libc::poll(&mut p, 1, timeout.as_millis() as i32) } {
        0 => Wait::Idle,
        n if n > 0 && p.revents & libc::POLLIN != 0 => Wait::Ready,
        _ => Wait::Failed,
    }
}
