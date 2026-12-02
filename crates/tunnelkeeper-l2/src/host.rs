//! Reads the host's routes, interfaces and DNS (no netns on macOS). Noise the
//! Daemon does not own is filtered: cloned/ARP entries, link-local and
//! multicast, lo0.

use std::collections::BTreeSet;

use tunnelkeeper_l1::cmd::{output, run};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NetState {
    /// (dest, gateway, interface) of every real route, both families.
    pub routes: BTreeSet<(String, String, String)>,
    pub links: BTreeSet<String>,
    /// SCDynamicStore keys of our services.
    pub services: BTreeSet<String>,
}

fn routes(family: &str) -> BTreeSet<(String, String, String)> {
    run("netstat", &["-rn", "-f", family])
        .lines()
        .filter_map(|l| {
            let f: Vec<&str> = l.split_whitespace().collect();
            if f.len() < 4 || f[0] == "Destination" {
                return None;
            }
            let (dest, gw, flags, iface) = (f[0], f[1], f[2], f[3]);
            // I: interface-scoped (configd adds a scoped default per service).
            let noise = flags.contains('W')
                || flags.contains('L')
                || flags.contains('I')
                || dest.starts_with("fe80")
                || dest.starts_with("ff")
                || dest.starts_with("224")
                || dest.starts_with("255")
                || iface == "lo0";
            (!noise).then(|| (dest.to_owned(), gw.to_owned(), iface.to_owned()))
        })
        .collect()
}

pub fn links() -> BTreeSet<String> {
    run("ifconfig", &["-l"])
        .split_whitespace()
        .map(str::to_owned)
        .collect()
}

/// `State:/Network/Service/tunnelkeeper-*` keys.
pub fn services() -> BTreeSet<String> {
    let o = output(
        "sh",
        &[
            "-c",
            "echo 'list State:/Network/Service/tunnelkeeper-.*' | scutil",
        ],
    );
    String::from_utf8_lossy(&o.stdout)
        .lines()
        .filter_map(|l| l.split_once(" = ").map(|(_, k)| k.trim().to_owned()))
        .collect()
}

/// Removes every key of our services (a test that ended with a Tunnel up).
pub fn remove_services() {
    for k in services() {
        let _ = output("sh", &["-c", &format!("echo 'remove {k}' | scutil")]);
    }
}

pub fn state() -> NetState {
    let mut routes_all = routes("inet");
    routes_all.extend(routes("inet6"));
    NetState {
        routes: routes_all,
        links: links(),
        services: services(),
    }
}

/// `interface:` of `route -n get`.
pub fn route_dev(dest: &str) -> Option<String> {
    let mut args = vec!["-n", "get"];
    if dest.contains(':') {
        args.push("-inet6");
    }
    args.push(dest);
    String::from_utf8_lossy(&output("route", &args).stdout)
        .lines()
        .find_map(|l| l.trim().strip_prefix("interface: ").map(str::to_owned))
}

/// One value block of a dynamic store key (`show`), empty when missing.
pub fn scutil_show(key: &str) -> String {
    let o = output("sh", &["-c", &format!("echo 'show {key}' | scutil")]);
    String::from_utf8_lossy(&o.stdout).into_owned()
}
