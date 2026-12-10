//! The Daemon under test: `tunnelkeeper daemon run` from the stage as a
//! transient systemd service in the test's netns (§C.test, T28).
//!
//! Per test, three units share the netns and a private dir:
//! - `<id>-bus`: `dbus-daemon --system` on a private `/run/dbus`;
//! - `<id>-resolved`: `systemd-resolved` on that bus (production DNS path,
//!   never the host's resolver);
//! - `<id>-daemon`: the Daemon with its fixed paths bound to the private
//!   dir, §C.arch hardening, `KillMode=mixed` (SIGTERM to the Daemon only, so the
//!   Daemon stops its Engines itself (V38); a Daemon that dies without that
//!   takes the rest of the cgroup with SIGKILL).
//!
//! Everything the Daemon writes lands under [`Daemon::dir`] (V5 scan).

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::time::Duration;

use tunnelkeeper_api::client::Client;

use crate::cmd::{eventually, keep, output, poll, quiet, run};
use crate::net::{Netns, unique};
use crate::stage;

/// §C.arch Linux unit `CapabilityBoundingSet`. Keep equal to the spec.
/// CAP_CHOWN: `server::bind` gives the socket to the group; CAP_KILL:
/// signals to Engines that dropped to nobody (stop, SIGUSR2) (B26).
pub const CAPS: &str =
    "CAP_NET_ADMIN CAP_NET_BIND_SERVICE CAP_NET_RAW CAP_SETUID CAP_SETGID CAP_CHOWN CAP_KILL";

/// Fixed Daemon paths (§C.arch) -> per-test subdir.
const BINDS: [(&str, &str); 5] = [
    ("run", "/run/tunnelkeeper"),
    ("state", "/var/lib/tunnelkeeper"),
    ("profiles", "/etc/tunnelkeeper/profiles"),
    ("tmp", "/tmp"),
    ("resolve", "/run/systemd/resolve"),
];

/// Host mount points systemd creates for the binds when missing; removed
/// again (if still empty) when the test ends.
const MOUNT_POINTS: [&str; 4] = [
    "/etc/tunnelkeeper/profiles",
    "/etc/tunnelkeeper",
    "/var/lib/tunnelkeeper",
    "/run/tunnelkeeper",
];

pub struct Daemon {
    /// Private per-test dir: run/ state/ profiles/ tmp/ dbus/ resolve/
    /// daemon.log
    pub dir: PathBuf,
    pub id: String,
    netns: String,
    created: Vec<&'static str>,
    /// Extra unit props: files bound read-only over host paths.
    ro_binds: Vec<String>,
}

fn mkdir(p: &Path, mode: u32) {
    fs::create_dir_all(p).unwrap_or_else(|e| panic!("mkdir {}: {e}", p.display()));
    fs::set_permissions(p, fs::Permissions::from_mode(mode)).unwrap();
}

fn unit_active(unit: &str) -> bool {
    quiet("systemctl", &["is-active", "--quiet", unit])
}

impl Daemon {
    /// Starts bus + resolved + Daemon in `netns`; returns once the
    /// Daemon's socket accepts.
    pub fn start(netns: &Netns) -> Self {
        Self::start_with(netns, &[])
    }

    /// As [`Daemon::start`]; each `(path, content)` in `files` is written
    /// to the private dir and bound read-only over host `path` in the
    /// Daemon unit (Daemon + Engines see it; nothing else does).
    pub fn start_with(netns: &Netns, files: &[(&str, &str)]) -> Self {
        let exe = stage::exe();
        let id = unique("tkl1");
        let dir = stage::root().join(&id);
        let _ = fs::remove_dir_all(&dir);
        mkdir(&dir, 0o755);
        mkdir(&dir.join("run"), 0o750);
        run(
            "chgrp",
            &["tunnelkeeper", dir.join("run").to_str().unwrap()],
        );
        mkdir(&dir.join("state"), 0o700);
        mkdir(&dir.join("profiles"), 0o755);
        mkdir(&dir.join("tmp"), 0o1777);
        mkdir(&dir.join("dbus"), 0o755);
        mkdir(&dir.join("resolve"), 0o755);
        run(
            "chown",
            &["systemd-resolve:", dir.join("resolve").to_str().unwrap()],
        );
        let created = MOUNT_POINTS
            .into_iter()
            .filter(|p| !Path::new(p).exists())
            .collect();
        let ro_binds = files
            .iter()
            .enumerate()
            .map(|(i, (to, content))| {
                let host = dir.join(format!("ro-{i}"));
                fs::write(&host, content).unwrap();
                fs::set_permissions(&host, fs::Permissions::from_mode(0o644)).unwrap();
                format!("BindReadOnlyPaths={}:{to}", host.display())
            })
            .collect();
        let d = Self {
            dir,
            id,
            netns: netns.path(),
            created,
            ro_binds,
        };
        d.start_bus();
        d.launch(&exe);
        d
    }

    pub fn unit(&self, part: &str) -> String {
        format!("{}-{part}.service", self.id)
    }

    fn bind(&self, sub: &str, to: &str) -> String {
        format!("BindPaths={}:{to}", self.dir.join(sub).display())
    }

    /// systemd-run with the common props: netns, collect, private bus.
    fn systemd_run(&self, part: &str, props: &[String], cmd: &[&str]) {
        let unit = self.unit(part);
        let mut a: Vec<String> = vec![
            format!("--unit={unit}"),
            "--collect".into(),
            "--quiet".into(),
            "-p".into(),
            format!("NetworkNamespacePath={}", self.netns),
            "-p".into(),
            self.bind("dbus", "/run/dbus"),
        ];
        for p in props {
            a.push("-p".into());
            a.push(p.clone());
        }
        a.extend(cmd.iter().map(|s| s.to_string()));
        let a: Vec<&str> = a.iter().map(String::as_str).collect();
        run("systemd-run", &a);
    }

    pub fn bus_address(&self) -> String {
        format!(
            "unix:path={}",
            self.dir.join("dbus/system_bus_socket").display()
        )
    }

    fn start_bus(&self) {
        self.systemd_run(
            "bus",
            &[],
            &[
                "/usr/bin/dbus-daemon",
                "--system",
                "--nofork",
                "--nopidfile",
            ],
        );
        let sock = self.dir.join("dbus/system_bus_socket");
        if !poll(Duration::from_secs(10), || sock.exists()) {
            panic!("private system bus did not start\n{}", self.unit_log("bus"));
        }
        self.systemd_run(
            "resolved",
            &[
                self.bind("resolve", "/run/systemd/resolve"),
                // networkd's per-ifindex link state (DNS of the host's links)
                // must not land on the test netns's links with the same index.
                "TemporaryFileSystem=/run/systemd/netif".into(),
                "User=systemd-resolve".into(),
                // As the distro's systemd-resolved.service: systemd ≤ 255
                // (Ubuntu 24.04) drops its other caps at start (CAP_SETPCAP).
                "AmbientCapabilities=CAP_SETPCAP CAP_NET_BIND_SERVICE CAP_NET_RAW".into(),
                "CapabilityBoundingSet=CAP_SETPCAP CAP_NET_BIND_SERVICE CAP_NET_RAW".into(),
            ],
            &["/usr/lib/systemd/systemd-resolved"],
        );
        let addr = self.bus_address();
        let up = poll(Duration::from_secs(10), || {
            output(
                "busctl",
                &[
                    &format!("--address={addr}"),
                    "call",
                    "org.freedesktop.DBus",
                    "/org/freedesktop/DBus",
                    "org.freedesktop.DBus",
                    "NameHasOwner",
                    "s",
                    "org.freedesktop.resolve1",
                ],
            )
            .stdout
            .starts_with(b"b true")
        });
        if !up {
            panic!(
                "resolved did not take org.freedesktop.resolve1 on the private bus\n{}\n{}",
                self.unit_log("resolved"),
                self.unit_log("bus")
            );
        }
    }

    /// `systemctl status` + the last journal lines of one of this test's
    /// units, for a failure message.
    pub fn unit_log(&self, part: &str) -> String {
        let unit = self.unit(part);
        let status = output("systemctl", &["status", "--no-pager", "-l", &unit]);
        let journal = output("journalctl", &["-u", &unit, "-n", "40", "--no-pager"]);
        format!(
            "--- {unit} ---\n{}{}",
            String::from_utf8_lossy(&status.stdout),
            String::from_utf8_lossy(&journal.stdout)
        )
    }

    fn launch(&self, exe: &Path) {
        let log = self.dir.join("daemon.log");
        let mut props: Vec<String> = BINDS
            .iter()
            .filter(|(sub, _)| *sub != "resolve")
            .map(|(sub, to)| self.bind(sub, to))
            .collect();
        props.extend(self.ro_binds.iter().cloned());
        props.extend([
            self.bind("resolve", "/run/systemd/resolve"),
            "ProtectSystem=strict".into(),
            format!(
                "ReadWritePaths={}",
                BINDS
                    .iter()
                    .map(|(_, to)| *to)
                    .collect::<Vec<_>>()
                    .join(" ")
            ),
            format!("CapabilityBoundingSet={CAPS}"),
            "NoNewPrivileges=yes".into(),
            "KillMode=mixed".into(),
            "Type=exec".into(),
            format!("StandardOutput=append:{}", log.display()),
            format!("StandardError=append:{}", log.display()),
        ]);
        self.systemd_run("daemon", &props, &[exe.to_str().unwrap(), "daemon", "run"]);
        let sock = self.socket();
        eventually(
            &format!("Daemon socket; log:\n{}", self.log()),
            Duration::from_secs(10),
            || std::os::unix::net::UnixStream::connect(&sock).is_ok(),
        );
    }

    pub fn socket(&self) -> PathBuf {
        self.dir.join("run/tunnelkeeper.sock")
    }

    pub async fn client(&self) -> Client {
        Client::connect(self.socket(), Vec::new())
            .await
            .unwrap_or_else(|e| panic!("attach: {e}; log:\n{}", self.log()))
    }

    pub fn log(&self) -> String {
        fs::read_to_string(self.dir.join("daemon.log")).unwrap_or_default()
    }

    pub fn main_pid(&self) -> u32 {
        run(
            "systemctl",
            &["show", "-P", "MainPID", &self.unit("daemon")],
        )
        .trim()
        .parse()
        .unwrap()
    }

    /// Every pid in the Daemon unit's cgroup (Daemon + Engines).
    pub fn cgroup_pids(&self) -> Vec<u32> {
        let cg = run(
            "systemctl",
            &["show", "-P", "ControlGroup", &self.unit("daemon")],
        );
        let cg = cg.trim();
        if cg.is_empty() {
            return Vec::new();
        }
        fs::read_to_string(format!("/sys/fs/cgroup{cg}/cgroup.procs"))
            .unwrap_or_default()
            .lines()
            .filter_map(|l| l.trim().parse().ok())
            .collect()
    }

    /// Pids in the cgroup whose comm is `name` (an Engine).
    pub fn pids_named(&self, name: &str) -> Vec<u32> {
        self.cgroup_pids()
            .into_iter()
            .filter(|p| {
                fs::read_to_string(format!("/proc/{p}/comm")).is_ok_and(|c| c.trim() == name)
            })
            .collect()
    }

    /// Real uid of a pid (from `/proc/<pid>/status`).
    pub fn uid_of(pid: u32) -> u32 {
        fs::read_to_string(format!("/proc/{pid}/status"))
            .unwrap()
            .lines()
            .find_map(|l| l.strip_prefix("Uid:"))
            .and_then(|v| v.split_whitespace().next())
            .and_then(|v| v.parse().ok())
            .expect("Uid line")
    }

    /// `kill -9` the Daemon's main pid only, as a crash would; waits until
    /// systemd has stopped the unit (and so its cgroup).
    pub fn kill9(&self) {
        let pid = self.main_pid().to_string();
        run("kill", &["-9", &pid]);
        let unit = self.unit("daemon");
        eventually(
            "daemon unit gone after kill -9",
            Duration::from_secs(15),
            || !unit_active(&unit),
        );
    }

    /// `systemctl stop` of the Daemon unit only (resolved and the bus stay for
    /// the asserts), as production stops it (V38); returns systemd's verdict
    /// lines from the journal.
    /// `--collect` also drops a failed unit, so `show` would read
    /// `success` / 0 for any exit; only the journal keeps the real result.
    pub fn stop_daemon(&self) -> String {
        let unit = self.unit("daemon");
        run("systemctl", &["stop", &unit]);
        let verdict = || {
            run("journalctl", &["-u", &unit, "--no-pager", "-o", "cat"])
                .lines()
                .filter(|l| {
                    l.contains("Deactivated successfully") || l.contains("Failed with result")
                })
                .collect::<Vec<_>>()
                .join("\n")
        };
        eventually(
            "daemon unit ended after stop",
            Duration::from_secs(20),
            || !verdict().is_empty(),
        );
        verdict()
    }

    /// Starts the Daemon unit again (same dirs, same netns).
    pub fn restart(&self) {
        let unit = self.unit("daemon");
        quiet("systemctl", &["reset-failed", &unit]);
        self.launch(&stage::exe());
    }

    pub fn stop(&self) {
        for part in ["daemon", "resolved", "bus"] {
            let u = self.unit(part);
            quiet("systemctl", &["stop", &u]);
            quiet("systemctl", &["reset-failed", &u]);
        }
    }

    /// resolved's view of one link, over the private bus.
    pub fn link_dns(&self, netns: &Netns, iface: &str) -> LinkDns {
        let idx = netns
            .ip(&["-o", "link", "show", "dev", iface])
            .split(':')
            .next()
            .unwrap()
            .trim()
            .to_owned();
        let addr = format!("--address={}", self.bus_address());
        let busctl = |args: &[&str]| -> Option<serde_json::Value> {
            let mut a = vec![addr.as_str(), "--json=short"];
            a.extend_from_slice(args);
            let o = output("busctl", &a);
            o.status
                .success()
                .then(|| serde_json::from_slice(&o.stdout).unwrap())
        };
        let Some(path) = busctl(&[
            "call",
            "org.freedesktop.resolve1",
            "/org/freedesktop/resolve1",
            "org.freedesktop.resolve1.Manager",
            "GetLink",
            "i",
            &idx,
        ]) else {
            return LinkDns::default();
        };
        let path = path["data"][0].as_str().unwrap().to_owned();
        let prop = |name: &str| {
            busctl(&[
                "get-property",
                "org.freedesktop.resolve1",
                &path,
                "org.freedesktop.resolve1.Link",
                name,
            ])
            .map(|v| v["data"].clone())
            .unwrap_or_default()
        };
        let servers = prop("DNS")
            .as_array()
            .into_iter()
            .flatten()
            .map(|s| {
                let bytes: Vec<u8> = s[1]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|b| b.as_u64().unwrap() as u8)
                    .collect();
                match bytes.len() {
                    4 => std::net::Ipv4Addr::from(<[u8; 4]>::try_from(bytes).unwrap()).to_string(),
                    _ => std::net::Ipv6Addr::from(<[u8; 16]>::try_from(bytes).unwrap()).to_string(),
                }
            })
            .collect();
        let domains = prop("Domains")
            .as_array()
            .into_iter()
            .flatten()
            .map(|d| (d[0].as_str().unwrap().to_owned(), d[1].as_bool().unwrap()))
            .collect();
        let default_route = prop("DefaultRoute").as_bool().unwrap_or(false);
        LinkDns {
            servers,
            domains,
            default_route,
        }
    }
}

/// One link's DNS in resolved. Empty = nothing set.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct LinkDns {
    pub servers: Vec<String>,
    /// (domain, routing-only)
    pub domains: Vec<(String, bool)>,
    pub default_route: bool,
}

impl Drop for Daemon {
    fn drop(&mut self) {
        if std::thread::panicking() {
            eprintln!("--- daemon.log ({}) ---\n{}", self.id, self.log());
        }
        self.stop();
        for p in &self.created {
            let _ = fs::remove_dir(p);
        }
        if !keep() {
            let _ = fs::remove_dir_all(&self.dir);
        }
    }
}
