//! A named network namespace (`ip netns`), read through `ip -n`.

use std::sync::atomic::{AtomicU32, Ordering};

use crate::cmd::{quiet, run};

pub struct Netns {
    pub name: String,
}

/// `tkl1-<pid>-<n>`: unique per test process and test.
pub fn unique(prefix: &str) -> String {
    static N: AtomicU32 = AtomicU32::new(0);
    format!(
        "{prefix}-{}-{}",
        std::process::id(),
        N.fetch_add(1, Ordering::Relaxed)
    )
}

impl Netns {
    pub fn new() -> Self {
        let name = unique("tkl1");
        run("ip", &["netns", "add", &name]);
        let ns = Self { name };
        ns.ip(&["link", "set", "lo", "up"]);
        ns
    }

    pub fn path(&self) -> String {
        format!("/run/netns/{}", self.name)
    }

    /// `ip -n <ns> args`.
    pub fn ip(&self, args: &[&str]) -> String {
        let mut a = vec!["-n", self.name.as_str()];
        a.extend_from_slice(args);
        run("ip", &a)
    }

    /// Runs `args` inside the netns; true when it exits 0.
    pub fn exec_ok(&self, args: &[&str]) -> bool {
        let mut a = vec!["netns", "exec", self.name.as_str()];
        a.extend_from_slice(args);
        crate::cmd::output("ip", &a).status.success()
    }

    /// Main-table routes of one family (`-4`/`-6`), one per line, sorted.
    pub fn routes(&self, family: &str) -> Vec<String> {
        let mut v: Vec<String> = self
            .ip(&[family, "route", "show", "table", "main"])
            .lines()
            .map(|l| l.trim().to_owned())
            .filter(|l| !l.is_empty())
            .collect();
        v.sort();
        v
    }

    /// Link names.
    pub fn links(&self) -> Vec<String> {
        self.ip(&["-o", "link", "show"])
            .lines()
            .filter_map(|l| l.split(": ").nth(1))
            .map(|n| n.split('@').next().unwrap_or(n).to_owned())
            .collect()
    }

    /// Our tuns (`tkN`).
    pub fn tuns(&self) -> Vec<String> {
        self.links()
            .into_iter()
            .filter(|l| l.starts_with("tk") && l[2..].chars().all(|c| c.is_ascii_digit()))
            .collect()
    }

    /// `dev` of `ip route get <dest>`; None when unreachable.
    pub fn route_dev(&self, dest: &str) -> Option<String> {
        let fam = if dest.contains(':') { "-6" } else { "-4" };
        let out = crate::cmd::output("ip", &["-n", &self.name, fam, "route", "get", dest]);
        let out = String::from_utf8_lossy(&out.stdout).into_owned();
        let mut words = out.split_whitespace();
        words.find(|w| *w == "dev")?;
        words.next().map(str::to_owned)
    }
}

impl Default for Netns {
    fn default() -> Self {
        Self::new()
    }
}

impl Drop for Netns {
    fn drop(&mut self) {
        quiet("ip", &["netns", "del", &self.name]);
    }
}
