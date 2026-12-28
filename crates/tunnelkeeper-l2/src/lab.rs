//! One test's world: the lo0 alias Gateway, its fake, the Daemon; or, for
//! the local-only tests (T44), the Daemon alone against a Gateway host on
//! the LAN (`TK_L2_REMOTE`).

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use tunnelkeeper_l1::cmd::{is_root, poll, quiet, run};

use crate::daemon::Daemon;
use crate::host::{self, NetState};
use crate::openconnect::Openconnect;
use crate::openvpn::Openvpn;

/// On lo0: its host route exists, so the Daemon's pin is skipped
/// (`macos_pin_skipped_for_local_gateway`, Gate A).
pub const GATEWAY: &str = "10.231.0.1";

/// Field order = drop order.
pub struct Lab<F> {
    pub daemon: Daemon,
    pub fake: F,
    _alias: Option<Alias>,
    done: Arc<AtomicBool>,
}

struct Alias;

impl Alias {
    fn new() -> Self {
        run("ifconfig", &["lo0", "alias", GATEWAY, "255.255.255.255"]);
        Self
    }
}

impl Drop for Alias {
    fn drop(&mut self) {
        quiet("ifconfig", &["lo0", "-alias", GATEWAY]);
    }
}

/// A hang must fail the run, never stall CI (ci/l2/run.sh clears leftovers).
fn watchdog(done: Arc<AtomicBool>) {
    let limit = Duration::from_secs(300);
    std::thread::spawn(move || {
        let deadline = Instant::now() + limit;
        while Instant::now() < deadline {
            if done.load(Ordering::Relaxed) {
                return;
            }
            std::thread::sleep(Duration::from_millis(500));
        }
        eprintln!("L2 watchdog: test still running after {limit:?}");
        std::process::exit(101);
    });
}

impl Lab<Openvpn> {
    pub fn openvpn(user: &str, pass: &str) -> Self {
        Self::with(|| Openvpn::start(user, pass))
    }
}

impl Lab<Openconnect> {
    pub fn openconnect() -> Self {
        Self::with(Openconnect::start)
    }
}

impl Lab<()> {
    /// The Daemon only; the Gateway is the LAN host ci/l2/local.sh set up
    /// (`TK_L2_REMOTE`, its address). Not local, so the Daemon pins it.
    pub fn remote() -> (Self, String) {
        let gw = std::env::var("TK_L2_REMOTE")
            .expect("TK_L2_REMOTE unset: run through ci/l2/local.sh with a Gateway host");
        (Self::build(false, || ()), gw)
    }

    /// The Daemon only, for a Gateway nobody needs to answer as.
    pub fn daemon_only() -> Self {
        Self::build(false, || ())
    }
}

impl<F> Lab<F> {
    fn with(fake: impl FnOnce() -> F) -> Self {
        Self::build(true, fake)
    }

    fn build(local: bool, fake: impl FnOnce() -> F) -> Self {
        assert!(is_root(), "L2 needs root");
        let done = Arc::new(AtomicBool::new(false));
        watchdog(done.clone());
        let alias = local.then(Alias::new);
        let fake = fake();
        let daemon = Daemon::start();
        Self {
            daemon,
            fake,
            _alias: alias,
            done,
        }
    }

    pub fn state(&self) -> NetState {
        host::state()
    }

    /// Waits until the host is back to `base`.
    pub fn until_state(&self, base: &NetState, timeout: Duration) {
        let mut last = self.state();
        let ok = poll(timeout, || {
            last = self.state();
            last == *base
        });
        let diff = |a: &NetState, b: &NetState| {
            format!(
                "routes {:?} links {:?} services {:?}",
                a.routes.difference(&b.routes).collect::<Vec<_>>(),
                a.links.difference(&b.links).collect::<Vec<_>>(),
                a.services.difference(&b.services).collect::<Vec<_>>()
            )
        };
        assert!(
            ok,
            "host not back to baseline:\nleft behind: {}\nmissing: {}",
            diff(&last, base),
            diff(base, &last)
        );
    }
}

impl<F> Drop for Lab<F> {
    fn drop(&mut self) {
        self.done.store(true, Ordering::Relaxed);
    }
}
