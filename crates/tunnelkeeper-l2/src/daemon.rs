//! The Daemon under test as a launchd job. launchd kills the job's process
//! group with it (`AbandonProcessGroup` unset) and restarts it (`KeepAlive`),
//! as the production plist does.

use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use tunnelkeeper_api::client::Client;
use tunnelkeeper_l1::cmd::{eventually, output, quiet, run};
use tunnelkeeper_l1::scan;

use crate::host;

pub const LABEL: &str = "space.noomz.tunnelkeeper.l2";
const PLIST: &str = "/Library/tk-l2/space.noomz.tunnelkeeper.l2.plist";
pub const SOCKET: &str = "/var/run/tunnelkeeper/tunnelkeeper.sock";
pub const STATE: &str = "/Library/Application Support/tunnelkeeper/state";
const LOG: &str = "/Library/Logs/tunnelkeeper/launchd.log";

/// Everything the Daemon and its Engines may write (§C.arch): V5 scans it,
/// and each test starts and ends without it.
pub const OWNED: [&str; 4] = [
    "/var/run/tunnelkeeper",
    "/var/run/tunnelkeeper-user",
    "/Library/Application Support/tunnelkeeper",
    "/Library/Logs/tunnelkeeper",
];

/// Where an Engine's temp file would go: files newer than the Daemon's start
/// are scanned too (V5 names Engine temp files). System users' temp dirs
/// (root, nobody) live under /private/var/folders/zz.
const TEMP: [&str; 3] = [
    "/private/tmp",
    "/private/var/tmp",
    "/private/var/folders/zz",
];

pub struct Daemon {
    since: SystemTime,
}

fn env_dir(name: &str) -> PathBuf {
    let v = std::env::var_os(name)
        .unwrap_or_else(|| panic!("{name} unset: run the L2 suite through ci/l2/run.sh"));
    fs::canonicalize(&v).unwrap_or_else(|e| panic!("{name}={v:?}: {e}"))
}

/// The kit: `MacOS/`, `Helpers/`, fakes.
pub fn kit() -> PathBuf {
    env_dir("TK_L2_STAGE")
}

pub fn engines() -> PathBuf {
    env_dir("TK_L2_ENGINES")
}

fn target() -> String {
    format!("system/{LABEL}")
}

impl Daemon {
    pub fn start() -> Self {
        let since = SystemTime::now();
        for p in OWNED {
            assert!(
                !Path::new(p).exists(),
                "{p} exists: not ours to touch (a real install or a leftover)"
            );
        }
        assert!(
            host::services().is_empty(),
            "leftover services: {:?}",
            host::services()
        );
        let exe = kit().join("MacOS/tunnelkeeper");
        fs::create_dir_all("/Library/Logs/tunnelkeeper").unwrap();
        fs::write(
            PLIST,
            format!(
                r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>Label</key><string>{LABEL}</string>
<key>ProgramArguments</key><array><string>{}</string><string>daemon</string><string>run</string></array>
<key>RunAtLoad</key><true/>
<key>KeepAlive</key><true/>
<key>StandardOutPath</key><string>{LOG}</string>
<key>StandardErrorPath</key><string>{LOG}</string>
</dict></plist>
"#,
                exe.display()
            ),
        )
        .unwrap();
        run("chmod", &["644", PLIST]);
        let d = Self { since };
        run("launchctl", &["bootstrap", "system", PLIST]);
        d.wait_up();
        d
    }

    /// Until the socket accepts.
    pub fn wait_up(&self) {
        // launchd throttles a restart by up to 10 s after the last start.
        eventually(
            &format!("Daemon socket; log:\n{}", self.log()),
            Duration::from_secs(25),
            || std::os::unix::net::UnixStream::connect(SOCKET).is_ok(),
        );
    }

    pub async fn client(&self) -> Client {
        Client::connect(PathBuf::from(SOCKET), Vec::new())
            .await
            .unwrap_or_else(|e| panic!("attach: {e}; log:\n{}", self.log()))
    }

    pub fn log(&self) -> String {
        fs::read_to_string(LOG).unwrap_or_default()
    }

    pub fn pid(&self) -> Option<u32> {
        let o = output("launchctl", &["print", &target()]);
        String::from_utf8_lossy(&o.stdout)
            .lines()
            .find_map(|l| l.trim().strip_prefix("pid = "))
            .and_then(|v| v.parse().ok())
    }

    /// (pid, real uid) of the Daemon's children whose executable name is
    /// `engine` (the launcher's checked copy is `<engine>.<pid>.<n>`).
    pub fn engines_named(&self, engine: &str) -> Vec<(u32, u32)> {
        let Some(me) = self.pid() else {
            return Vec::new();
        };
        run("ps", &["-axo", "pid=,ppid=,ruid=,comm="])
            .lines()
            .filter_map(|l| {
                let mut f = l.split_whitespace();
                let pid: u32 = f.next()?.parse().ok()?;
                let ppid: u32 = f.next()?.parse().ok()?;
                // nobody prints as -2 (or 4294967294).
                let uid = f.next()?.parse::<i64>().ok()? as u32;
                let comm = f.next()?;
                let name = comm.rsplit('/').next()?;
                (ppid == me && name.starts_with(&format!("{engine}."))).then_some((pid, uid))
            })
            .collect()
    }

    /// `kill -9` the Daemon's main pid only, as a crash would; launchd
    /// restarts it. Waits until a new pid is up.
    pub fn kill9_and_wait_restart(&self) {
        let old = self.pid().expect("Daemon pid");
        run("kill", &["-9", &old.to_string()]);
        eventually(
            "launchd restarted the Daemon",
            Duration::from_secs(25),
            || self.pid().is_some_and(|p| p != old),
        );
        self.wait_up();
    }

    /// Stops the job as an uninstall does: `bootout` sends SIGTERM and removes
    /// the job, so KeepAlive cannot restart it and a next start's journal
    /// revert (V1) cannot stand in for the stopped Daemon's own teardown.
    /// Returns once the process is gone.
    pub fn bootout_and_wait_exit(&self) {
        run("launchctl", &["bootout", &target()]);
        eventually("Daemon process gone", Duration::from_secs(25), || {
            self.pid().is_none()
        });
    }

    /// V5: every file under [`OWNED`] holding one of `needles`, and every
    /// file in [`TEMP`] written since the Daemon started.
    pub fn secrets_on_disk(&self, needles: &[&str]) -> Vec<(PathBuf, String)> {
        let mut hits: Vec<_> = OWNED
            .iter()
            .flat_map(|d| scan::find(Path::new(d), needles))
            .collect();
        hits.extend(
            TEMP.iter()
                .flat_map(|d| scan::find(Path::new(d), needles))
                .filter(|(p, _)| {
                    fs::metadata(p)
                        .and_then(|m| m.modified())
                        .is_ok_and(|t| t >= self.since)
                }),
        );
        hits
    }

    pub fn files_scanned(&self) -> usize {
        OWNED.iter().map(|d| scan::count(Path::new(d))).sum()
    }
}

impl Drop for Daemon {
    fn drop(&mut self) {
        if std::thread::panicking() {
            eprintln!("--- launchd.log ---\n{}", self.log());
        }
        quiet("launchctl", &["bootout", &target()]);
        eventually("launchd job gone", Duration::from_secs(20), || {
            self.pid().is_none()
        });
        // The Daemon tears its Tunnels down on SIGTERM (V38), but a test that
        // failed, or a Daemon that missed its deadline, leaves DNS keys behind
        // and the journal goes with the dirs; the next start would refuse them.
        host::remove_services();
        for p in OWNED {
            let _ = fs::remove_dir_all(p);
        }
        let _ = fs::remove_file(PLIST);
    }
}
