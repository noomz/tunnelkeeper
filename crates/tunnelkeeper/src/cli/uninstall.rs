//! `uninstall` (§C.pkg). macOS: unregister the LaunchDaemon; launchd then stops the
//! Daemon, which tears every Tunnel down on SIGTERM (V38). We wait until its socket
//! stops accepting, since the cask removes the bundle right after. Profiles and
//! saved credentials stay.
//! Linux: the package manager removes the Daemon (`prerm`).

use std::path::Path;
use std::process::ExitCode;

#[cfg(target_os = "macos")]
use std::future::Future;
#[cfg(target_os = "macos")]
use std::time::Duration;

/// Frozen identifier (§C.pkg, V29).
#[cfg(target_os = "macos")]
const DAEMON_PLIST: &str = "space.noomz.tunnelkeeper.daemon.plist";
/// Twice the Daemon's 10 s teardown deadline.
#[cfg(target_os = "macos")]
const STOP_BOUND: Duration = Duration::from_secs(20);
#[cfg(target_os = "macos")]
const STOP_POLL: Duration = Duration::from_millis(200);

#[cfg(not(target_os = "macos"))]
pub async fn uninstall(_socket: &Path) -> ExitCode {
    eprintln!("On Linux the package manager removes tunnelkeeper:");
    eprintln!("  Debian/Ubuntu: sudo apt remove tunnelkeeper   (purge also deletes Profiles)");
    eprintln!("  Arch:          sudo pacman -R tunnelkeeper-bin");
    ExitCode::FAILURE
}

#[cfg(target_os = "macos")]
pub async fn uninstall(socket: &Path) -> ExitCode {
    use tunnelkeeper_platform::macos_service::{Service, unregister};
    match unregister(Service::Daemon {
        plist: DAEMON_PLIST,
    }) {
        Ok(()) => {
            let probe = || async {
                // Connect only: no hello, and the stream drops at once.
                Probe::of(tokio::net::UnixStream::connect(socket).await.map(drop))
            };
            match wait_stopped(probe, STOP_BOUND, STOP_POLL).await {
                Ok(()) => {}
                Err(Unstopped::Timeout) => {
                    eprintln!(
                        "Daemon unregistered but did not stop in time; routes or DNS of an open Tunnel may remain until it restarts."
                    );
                    return ExitCode::FAILURE;
                }
                Err(Unstopped::Unknown(e)) => {
                    eprintln!(
                        "Daemon unregistered, but its stop could not be checked ({e}); routes or DNS of an open Tunnel may remain until it restarts."
                    );
                    return ExitCode::FAILURE;
                }
            }
            eprintln!("Daemon unregistered; it tears its Tunnels down as it stops.");
            eprintln!("Profiles and saved credentials were kept.");
            eprintln!("Drag Tunnelkeeper.app to the Trash to finish.");
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("tunnelkeeper: unregister: {e}");
            ExitCode::FAILURE
        }
    }
}

/// One look at the Daemon socket.
#[cfg(target_os = "macos")]
#[derive(Debug)]
enum Probe {
    /// Connect succeeded: still serving, so still tearing down.
    Answers,
    /// Refused or gone: the socket closes last, so teardown has ended.
    Stopped,
    /// Any other error (e.g. not in the socket's group): no way to tell.
    Unknown(std::io::Error),
}

#[cfg(target_os = "macos")]
impl Probe {
    fn of(connect: std::io::Result<()>) -> Self {
        use std::io::ErrorKind;
        match connect {
            Ok(()) => Self::Answers,
            Err(e) if matches!(e.kind(), ErrorKind::ConnectionRefused | ErrorKind::NotFound) => {
                Self::Stopped
            }
            Err(e) => Self::Unknown(e),
        }
    }
}

#[cfg(target_os = "macos")]
#[derive(Debug)]
enum Unstopped {
    /// Still answering at the bound.
    Timeout,
    /// A probe could not tell; waiting longer would not help.
    Unknown(std::io::Error),
}

/// Polls until the probe says stopped; stops at `bound` or at the first
/// probe that cannot tell.
#[cfg(target_os = "macos")]
async fn wait_stopped<F, Fut>(
    mut probe: F,
    bound: Duration,
    poll: Duration,
) -> Result<(), Unstopped>
where
    F: FnMut() -> Fut,
    Fut: Future<Output = Probe>,
{
    let start = tokio::time::Instant::now();
    loop {
        match probe().await {
            Probe::Stopped => return Ok(()),
            Probe::Unknown(e) => return Err(Unstopped::Unknown(e)),
            Probe::Answers if start.elapsed() >= bound => return Err(Unstopped::Timeout),
            Probe::Answers => tokio::time::sleep(poll).await,
        }
    }
}

#[cfg(all(test, target_os = "macos"))]
mod tests {
    use std::cell::Cell;

    use super::*;

    const BOUND: Duration = Duration::from_secs(20);
    const POLL: Duration = Duration::from_millis(200);

    use std::io::{Error, ErrorKind};

    fn err(kind: ErrorKind) -> std::io::Result<()> {
        Err(Error::from(kind))
    }

    #[test]
    fn only_refused_or_missing_means_stopped() {
        assert!(matches!(Probe::of(Ok(())), Probe::Answers));
        for kind in [ErrorKind::ConnectionRefused, ErrorKind::NotFound] {
            assert!(matches!(Probe::of(err(kind)), Probe::Stopped), "{kind:?}");
        }
        for kind in [
            ErrorKind::PermissionDenied,
            ErrorKind::TimedOut,
            ErrorKind::Other,
        ] {
            assert!(
                matches!(Probe::of(err(kind)), Probe::Unknown(_)),
                "{kind:?}"
            );
        }
    }

    #[tokio::test(start_paused = true)]
    async fn stopped_daemon_needs_no_wait() {
        let start = tokio::time::Instant::now();
        let r = wait_stopped(|| async { Probe::Stopped }, BOUND, POLL).await;
        assert!(r.is_ok());
        assert_eq!(start.elapsed(), Duration::ZERO);
    }

    #[tokio::test(start_paused = true)]
    async fn waits_while_daemon_still_answers() {
        let probes = Cell::new(0);
        let probe = || {
            probes.set(probes.get() + 1);
            let up = probes.get() <= 2;
            async move { if up { Probe::Answers } else { Probe::Stopped } }
        };
        assert!(wait_stopped(probe, BOUND, POLL).await.is_ok());
        assert_eq!(probes.get(), 3);
    }

    #[tokio::test(start_paused = true)]
    async fn gives_up_at_the_bound() {
        let start = tokio::time::Instant::now();
        let r = wait_stopped(|| async { Probe::Answers }, BOUND, POLL).await;
        assert!(matches!(r, Err(Unstopped::Timeout)));
        assert_eq!(start.elapsed(), BOUND);
    }

    /// A probe that cannot tell (outside the socket's group) ends the wait
    /// at once, after any probes that still answered.
    #[tokio::test(start_paused = true)]
    async fn unverifiable_stop_ends_the_wait() {
        let probes = Cell::new(0);
        let probe = || {
            probes.set(probes.get() + 1);
            let up = probes.get() <= 2;
            async move {
                if up {
                    Probe::Answers
                } else {
                    Probe::of(err(ErrorKind::PermissionDenied))
                }
            }
        };
        let start = tokio::time::Instant::now();
        let r = wait_stopped(probe, BOUND, POLL).await;
        assert!(
            matches!(&r, Err(Unstopped::Unknown(e)) if e.kind() == ErrorKind::PermissionDenied),
            "{r:?}"
        );
        assert_eq!(probes.get(), 3);
        assert_eq!(start.elapsed(), POLL * 2);
    }
}
