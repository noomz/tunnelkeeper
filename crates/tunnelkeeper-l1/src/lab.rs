//! One test's world: client netns + Gateway fake joined by a veth, and the
//! Daemon in the client netns. Addresses are fixed: each netns is private.
//!
//! ```text
//! client netns: up0 10.231.0.2/24 fd00:231::2/64, default via the gw
//! fake netns:   gw0 10.231.0.1/24 fd00:231::1/64
//! ```

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use crate::cmd::{output, run};
use crate::fake::Fake;
use crate::net::Netns;
use crate::sandbox::Daemon;

pub const GATEWAY: &str = "10.231.0.1";
pub const GATEWAY6: &str = "fd00:231::1";
pub const CLIENT: &str = "10.231.0.2";

/// Ubuntu/Debian/Arch CA bundle path (§C.engine: openconnect `--cafile`).
const SYSTEM_CA: &str = "/etc/ssl/certs/ca-certificates.crt";

/// Field order = drop order: Daemon units stop before the fake and the
/// netns go away.
pub struct Lab {
    pub daemon: Daemon,
    pub fake: Fake,
    pub net: Netns,
    done: Arc<AtomicBool>,
}

/// A test still running after `TK_L1_TEST_TIMEOUT` seconds (default 300)
/// dumps the process tree and containers and exits the test process: a
/// hang must fail the run, never stall CI. run.sh clears what it left.
fn watchdog(done: Arc<AtomicBool>) {
    let limit = std::env::var("TK_L1_TEST_TIMEOUT")
        .ok()
        .and_then(|s| s.parse().ok())
        .map_or(Duration::from_secs(300), Duration::from_secs);
    let test = std::thread::current().name().unwrap_or("?").to_owned();
    std::thread::spawn(move || {
        let deadline = Instant::now() + limit;
        while Instant::now() < deadline {
            if done.load(Ordering::Relaxed) {
                return;
            }
            std::thread::sleep(Duration::from_millis(500));
        }
        let ps = output("ps", &["-eo", "pid,etime,args", "--forest"]);
        let docker = output("docker", &["ps"]);
        eprintln!(
            "L1 watchdog: {test} still running after {limit:?}\n{}\n{}",
            String::from_utf8_lossy(&ps.stdout),
            String::from_utf8_lossy(&docker.stdout)
        );
        std::process::exit(101);
    });
}

/// Routes (both families, main table) and links of the client netns.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NetState {
    pub v4: Vec<String>,
    pub v6: Vec<String>,
    pub links: Vec<String>,
}

impl Lab {
    /// Starts the fake `tk-l1-<fake>` with `env` + `args`, wires it, starts
    /// the Daemon.
    pub fn new(fake: &str, env: &[(&str, &str)], args: &[&str]) -> Self {
        Self::build(fake, env, args, None)
    }

    /// As [`Lab::new`] with no env or args; waits for `ready` in the fake's
    /// log, then binds the fake's file `ca` over the system CA bundle in the
    /// Daemon unit: the file the Daemon gives openconnect as `--cafile`
    /// when a Profile has no pin (daemon `openconnect::codec::CAFILE`).
    pub fn with_ca(fake: &str, ready: &str, ca: &str) -> Self {
        Self::build(fake, &[], &[], Some((ready, ca)))
    }

    fn build(fake: &str, env: &[(&str, &str)], args: &[&str], ca: Option<(&str, &str)>) -> Self {
        let done = Arc::new(AtomicBool::new(false));
        watchdog(done.clone());
        let net = Netns::new();
        let fake = Fake::start(fake, env, args);
        let pid = fake.pid.to_string();
        run(
            "ip",
            &[
                "link", "add", "up0", "netns", &net.name, "type", "veth", "peer", "name", "gw0",
                "netns", &pid,
            ],
        );
        net.ip(&["addr", "add", &format!("{CLIENT}/24"), "dev", "up0"]);
        net.ip(&["-6", "addr", "add", "fd00:231::2/64", "dev", "up0", "nodad"]);
        net.ip(&["link", "set", "up0", "up"]);
        net.ip(&["route", "add", "default", "via", GATEWAY, "dev", "up0"]);
        net.ip(&[
            "-6", "route", "add", "default", "via", GATEWAY6, "dev", "up0",
        ]);
        fake.ip(&["addr", "add", &format!("{GATEWAY}/24"), "dev", "gw0"]);
        fake.ip(&[
            "-6",
            "addr",
            "add",
            &format!("{GATEWAY6}/64"),
            "dev",
            "gw0",
            "nodad",
        ]);
        fake.ip(&["link", "set", "gw0", "up"]);
        // A Gateway with a default route, as real ones have (Access Server
        // refuses to start its VPN without one).
        fake.ip(&["route", "add", "default", "dev", "gw0"]);
        // Fakes whose start needs the network wait for this (openvpn-as).
        fake.sh("touch /tk-l1-net-ready");
        let daemon = match ca {
            None => Daemon::start(&net),
            Some((ready, path)) => {
                fake.wait_log(ready, Duration::from_secs(30));
                let pem = fake.read(path);
                assert!(pem.contains("BEGIN CERTIFICATE"), "{path}: {pem}");
                Daemon::start_with(&net, &[(SYSTEM_CA, &pem)])
            }
        };
        Self {
            daemon,
            fake,
            net,
            done,
        }
    }

    pub fn state(&self) -> NetState {
        NetState {
            v4: self.net.routes("-4"),
            // The kernel adds a tun's link-local route on its own schedule
            // (after carrier); nothing applies or reverts it.
            v6: self
                .net
                .routes("-6")
                .into_iter()
                .filter(|r| !(r.starts_with("fe80::/64 ") && r.contains("proto kernel")))
                .collect(),
            links: {
                let mut l = self.net.links();
                l.sort();
                l
            },
        }
    }

    /// Cuts (false) or restores (true) the path to the Gateway on the
    /// Gateway side (its replies to the client are blackholed): the client
    /// sees a transport failure while its own links and routes stay as they
    /// are.
    pub fn gateway_reachable(&self, up: bool) {
        let dest = format!("{CLIENT}/32");
        self.fake
            .ip(&["route", if up { "del" } else { "add" }, "blackhole", &dest]);
    }

    /// Waits until the client netns is back to `base`.
    pub fn until_state(&self, base: &NetState, timeout: Duration) {
        let mut last = self.state();
        let ok = crate::cmd::poll(timeout, || {
            last = self.state();
            last == *base
        });
        assert!(
            ok,
            "netns not back to baseline:\nwant {base:#?}\ngot {last:#?}"
        );
    }
}

impl Drop for Lab {
    fn drop(&mut self) {
        self.done.store(true, Ordering::Relaxed);
    }
}
