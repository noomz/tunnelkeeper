//! L0: the production systemd unit (`packaging/linux/tunnelkeeper.service`)
//! carries the §C.arch hardening and matches the L1 sandbox (T35). Parses
//! the file as `key=value` lines; runs on macOS and Linux, no root.
#![forbid(unsafe_code)]

use std::collections::BTreeMap;

use tunnelkeeper_l1::sandbox::CAPS;

const UNIT: &str = include_str!("../../../packaging/linux/tunnelkeeper.service");
const TMPFILES: &str = include_str!("../../../packaging/linux/tunnelkeeper.tmpfiles");

/// `(section, key)` -> every value in file order.
fn parse() -> BTreeMap<(String, String), Vec<String>> {
    let mut map: BTreeMap<(String, String), Vec<String>> = BTreeMap::new();
    let mut section = String::new();
    for line in UNIT.lines().map(str::trim) {
        if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
            continue;
        }
        if let Some(s) = line.strip_prefix('[').and_then(|l| l.strip_suffix(']')) {
            section = s.to_owned();
            continue;
        }
        let (k, v) = line
            .split_once('=')
            .unwrap_or_else(|| panic!("not key=value: {line}"));
        map.entry((section.clone(), k.trim().to_owned()))
            .or_default()
            .push(v.trim().to_owned());
    }
    map
}

fn get(key: &str) -> Option<String> {
    let map = parse();
    let v = map.get(&("Service".to_owned(), key.to_owned()))?;
    assert_eq!(v.len(), 1, "{key} set {} times", v.len());
    Some(v[0].clone())
}

fn is(key: &str, want: &str) {
    assert_eq!(get(key).as_deref(), Some(want), "{key}");
}

#[test]
fn unit_exec_and_restart() {
    is("ExecStart", "/usr/bin/tunnelkeeper daemon run");
    is("Type", "exec");
    is("Restart", "on-failure");
    is("KillMode", "mixed");
    is("SyslogIdentifier", "tunnelkeeper");
}

#[test]
fn unit_stop_timeout_above_daemon_teardown() {
    let t: u64 = get("TimeoutStopSec")
        .expect("TimeoutStopSec")
        .parse()
        .expect("whole seconds");
    assert!(
        (15..90).contains(&t),
        "TimeoutStopSec={t}: above the 10 s teardown, below 90 s"
    );
}

#[test]
fn unit_capabilities_equal_sandbox() {
    assert_eq!(get("CapabilityBoundingSet").as_deref(), Some(CAPS));
}

#[test]
fn unit_filesystem_hardening() {
    is("ProtectSystem", "strict");
    is("NoNewPrivileges", "yes");
    // openvpn needs a writable --tmp-dir (/tmp), read-only under strict.
    is("PrivateTmp", "yes");
    is("StateDirectory", "tunnelkeeper");
    is("StateDirectoryMode", "0700");
    is("RuntimeDirectory", "tunnelkeeper");
    is("RuntimeDirectoryMode", "0750");
    let rw = get("ReadWritePaths").expect("ReadWritePaths");
    let mut paths: Vec<&str> = rw
        .split_whitespace()
        .map(|p| p.trim_start_matches('-'))
        .collect();
    paths.sort_unstable();
    assert_eq!(
        paths,
        [
            "/etc/resolv.conf",
            "/etc/tunnelkeeper/profiles",
            "/run/resolvconf",
            "/var/lib/tunnelkeeper"
        ]
    );
    // Only the DNS fallbacks' paths may be missing (no resolvconf, no resolv.conf).
    for p in rw.split_whitespace() {
        assert_eq!(
            p.starts_with('-'),
            ["-/etc/resolv.conf", "-/run/resolvconf"].contains(&p),
            "{p}"
        );
    }
    // The Profile store dir exists before ReadWritePaths needs it.
    assert!(get("ConfigurationDirectory").is_some_and(|c| c.starts_with("tunnelkeeper")));
}

#[test]
fn tmpfiles_creates_the_optional_resolvconf_path() {
    // -/run/resolvconf is bound writable only if it exists when the unit starts.
    let rw = get("ReadWritePaths").expect("ReadWritePaths");
    let rc = rw
        .split_whitespace()
        .find(|p| p.ends_with("/resolvconf"))
        .and_then(|p| p.strip_prefix('-'))
        .expect("-/run/resolvconf in ReadWritePaths");
    let lines: Vec<Vec<&str>> = TMPFILES
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .map(|l| l.split_whitespace().collect())
        .collect();
    // Same line as Debian resolvconf's tmpfiles.d entry, else systemd-tmpfiles ignores one as a duplicate.
    assert_eq!(lines, [vec!["d", rc, "0755", "root", "root", "-"]]);
}

#[test]
fn unit_leaves_out_what_breaks_the_daemon() {
    let map = parse();
    // Absent as keys, whatever the value: a later '=yes' drop-in or edit then stands out.
    // B9: /proc/sys/net/ipv6/conf/<tun>/disable_ipv6 must stay writable. PrivateDevices: /dev/net/tun.
    // PrivateNetwork: Engines need the host netns.
    for k in ["ProtectKernelTunables", "PrivateDevices", "PrivateNetwork"] {
        assert!(
            !map.keys().any(|(_, key)| key == k),
            "{k} must not be set in the unit"
        );
    }
}

#[test]
fn unit_install_section() {
    let map = parse();
    let at = |s: &str, k: &str| map.get(&(s.to_owned(), k.to_owned())).cloned();
    assert_eq!(
        at("Install", "WantedBy"),
        Some(vec!["multi-user.target".to_owned()])
    );
    assert_eq!(at("Unit", "After"), Some(vec!["network.target".to_owned()]));
}
