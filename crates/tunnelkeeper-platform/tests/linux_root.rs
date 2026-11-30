//! L2 (root): systemd-resolved DNS per link on the real host (§C.arch T19).
//! Creates a `tkN` tun, sets Split then Full DNS on it, reverts. The host's
//! own resolver config is untouched (only our link changes), but it needs
//! root and a running resolved, so it is ignored by default:
//!
//!     cargo test -p tunnelkeeper-platform --test linux_root --no-run
//!     sudo target/debug/deps/linux_root-<hash> --ignored --test-threads=1
#![cfg(target_os = "linux")]
#![forbid(unsafe_code)]

use std::process::Command;
use std::time::{Duration, Instant};

use tunnelkeeper_platform::{Address, DnsConfig, DnsScope, Linux, Platform};

const SPLIT_DOMAIN: &str = "tk-test.invalid";
const SPLIT_DNS: &str = "198.18.77.53";
const FULL_DNS: &str = "198.18.77.54";

fn out(cmd: &str, args: &[&str]) -> String {
    let o = Command::new(cmd).args(args).output().expect(cmd);
    String::from_utf8_lossy(&o.stdout).into_owned()
}

/// `resolvectl <what> <iface>`: the text after "Link N (iface):".
fn link(what: &str, iface: &str) -> String {
    out("resolvectl", &[what, iface])
        .split_once("):")
        .map(|(_, v)| v.trim().to_owned())
        .unwrap_or_default()
}

fn eventually(what: &str, f: impl Fn() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(5);
    while !f() {
        assert!(Instant::now() < deadline, "timed out: {what}");
        std::thread::sleep(Duration::from_millis(100));
    }
}

/// Deletes the tun if an assertion fails first (resolved forgets its link).
struct Cleanup(String);

impl Drop for Cleanup {
    fn drop(&mut self) {
        let _ = Command::new("ip").args(["link", "del", &self.0]).output();
    }
}

#[tokio::test]
#[ignore = "root: needs systemd-resolved and CAP_NET_ADMIN on the host"]
async fn linux_resolved_dns() {
    assert_eq!(out("id", &["-u"]).trim(), "0", "run as root");
    assert_eq!(
        out("systemctl", &["is-active", "systemd-resolved"]).trim(),
        "active",
        "needs systemd-resolved"
    );
    let state = std::env::temp_dir().join(format!("tk-root-{}", std::process::id()));
    std::fs::create_dir_all(&state).unwrap();
    let os = Linux::new(&state);
    let a = os.create_tun().await.expect("tun");
    let _cleanup = Cleanup(a.clone());
    os.add_address(&Address {
        iface: a.clone(),
        addr: "198.18.77.2/32".parse().unwrap(),
        peer: None,
    })
    .await
    .expect("address");

    // Split: routing-only match-domain, never the default route.
    os.set_dns(&DnsConfig {
        iface: a.clone(),
        servers: vec![SPLIT_DNS.parse().unwrap()],
        scope: DnsScope::Match {
            domains: vec![SPLIT_DOMAIN.into()],
        },
    })
    .await
    .expect("split dns");
    eventually("split servers", || link("dns", &a).contains(SPLIT_DNS));
    assert_eq!(link("domain", &a), format!("~{SPLIT_DOMAIN}"));
    assert_eq!(link("default-route", &a), "no");

    // Full: `~.` + default route, replacing the split settings.
    os.set_dns(&DnsConfig {
        iface: a.clone(),
        servers: vec![FULL_DNS.parse().unwrap()],
        scope: DnsScope::Primary,
    })
    .await
    .expect("full dns");
    eventually("full servers", || link("dns", &a) == FULL_DNS);
    assert_eq!(link("domain", &a), "~.");
    assert_eq!(link("default-route", &a), "yes");

    // Revert, twice (V1: idempotent).
    os.clear_dns(&a).await.expect("clear");
    eventually("dns cleared", || link("dns", &a).is_empty());
    assert!(link("domain", &a).is_empty());
    os.clear_dns(&a).await.expect("clear twice");
    os.destroy_tun(&a).await.expect("destroy");
    os.clear_dns(&a)
        .await
        .expect("clear after the link is gone");
    let _ = std::fs::remove_dir_all(&state);
}
