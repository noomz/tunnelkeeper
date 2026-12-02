//! A Gateway fake: one container (`ci/l1/fakes/<name>`, image
//! `tk-l1-<name>`), started with `--network none`; [`crate::Lab`] moves
//! one end of a veth into its netns.

use std::time::Duration;

use crate::cmd::{eventually, output, quiet, run};
use crate::net::unique;

pub struct Fake {
    pub name: String,
    /// Init pid of the container: its netns is `/proc/<pid>/ns/net`.
    pub pid: u32,
}

impl Fake {
    /// `docker run -d` the image `tk-l1-<fake>` with `env` and `args`.
    /// NET_ADMIN + `/dev/net/tun` for VPN servers; nothing published.
    pub fn start(fake: &str, env: &[(&str, &str)], args: &[&str]) -> Self {
        let name = unique("tkl1-fake");
        let image = format!("tk-l1-{fake}");
        let mut a = vec![
            "run",
            "-d",
            "--name",
            &name,
            "--network",
            "none",
            "--cap-add",
            "NET_ADMIN",
            "--device",
            "/dev/net/tun",
            "--sysctl",
            "net.ipv6.conf.all.disable_ipv6=0",
        ];
        let env: Vec<String> = env.iter().map(|(k, v)| format!("{k}={v}")).collect();
        for e in &env {
            a.extend(["-e", e.as_str()]);
        }
        a.push(&image);
        a.extend_from_slice(args);
        run("docker", &a);
        let mut fake = Self { name, pid: 0 };
        fake.pid = run("docker", &["inspect", "-f", "{{.State.Pid}}", &fake.name])
            .trim()
            .parse()
            .expect("container pid");
        fake
    }

    /// `sh -c script` inside the container; must succeed.
    pub fn sh(&self, script: &str) -> String {
        run("docker", &["exec", &self.name, "sh", "-c", script])
    }

    /// Like [`Self::sh`], returning whether it exited 0.
    pub fn sh_ok(&self, script: &str) -> bool {
        output("docker", &["exec", &self.name, "sh", "-c", script])
            .status
            .success()
    }

    pub fn read(&self, path: &str) -> String {
        run("docker", &["exec", &self.name, "cat", path])
    }

    pub fn logs(&self) -> String {
        let o = output("docker", &["logs", &self.name]);
        format!(
            "{}{}",
            String::from_utf8_lossy(&o.stdout),
            String::from_utf8_lossy(&o.stderr)
        )
    }

    pub fn wait_log(&self, needle: &str, timeout: Duration) {
        eventually(&format!("{} logs {needle:?}", self.name), timeout, || {
            self.logs().contains(needle)
        });
    }

    /// `ip` in the container's netns (from the host: the image need not
    /// ship iproute2).
    pub fn ip(&self, args: &[&str]) -> String {
        let pid = self.pid.to_string();
        let mut a = vec!["-t", pid.as_str(), "-n", "ip"];
        a.extend_from_slice(args);
        run("nsenter", &a)
    }
}

impl Drop for Fake {
    fn drop(&mut self) {
        if std::thread::panicking() {
            eprintln!("--- {} logs ---\n{}", self.name, self.logs());
        }
        quiet("docker", &["rm", "-f", &self.name]);
    }
}
