//! L1 smoke: the sandbox itself (§C.test, T28). Root; run via ci/l1/run.sh.
#![cfg(target_os = "linux")]
#![forbid(unsafe_code)]

use tunnelkeeper_l1::cmd::run;

/// Host routes without the tokens that change on their own (RA lifetimes,
/// carrier flags of other links).
fn host_routes() -> Vec<String> {
    let mut v: Vec<String> = ["-4", "-6"]
        .iter()
        .flat_map(|f| {
            run("ip", &[f, "route"])
                .lines()
                .map(str::to_owned)
                .collect::<Vec<_>>()
        })
        .map(|l| {
            let mut words = l.split_whitespace().peekable();
            let mut out = Vec::new();
            while let Some(w) = words.next() {
                match w {
                    "linkdown" => {}
                    "expires" => {
                        words.next();
                    }
                    w => out.push(w),
                }
            }
            out.join(" ")
        })
        .collect();
    v.sort();
    v
}
use tunnelkeeper_l1::{Daemon, Netns};

/// The Daemon starts from the stage in its netns with its fixed paths
/// private, answers a Client, and changes nothing on the host.
#[tokio::test]
#[ignore = "L1: root"]
async fn daemon_starts_in_sandbox() {
    let routes = host_routes();
    let host_links = run("ip", &["-o", "link", "show"]).lines().count();
    let had_etc = std::path::Path::new("/etc/tunnelkeeper").exists();
    let net = Netns::new();
    let daemon = Daemon::start(&net);
    let client = daemon.client().await;
    assert_eq!(client.mirror().tunnels().count(), 0);
    assert!(
        daemon.dir.join("state/epoch").exists(),
        "epoch in private state"
    );
    assert!(
        daemon.dir.join("state/journal").exists(),
        "journal in private state"
    );
    assert!(
        !std::path::Path::new("/var/lib/tunnelkeeper/epoch").exists(),
        "host state dir untouched"
    );
    let cli = std::process::Command::new(tunnelkeeper_l1::stage::exe())
        .arg("status")
        .env("TUNNELKEEPER_SOCKET", daemon.socket())
        .output()
        .unwrap();
    assert!(cli.status.success(), "{cli:?}");
    assert!(String::from_utf8_lossy(&cli.stdout).starts_with("ID"));
    drop(client);
    drop(daemon);
    drop(net);
    assert_eq!(routes, host_routes());
    assert_eq!(
        host_links,
        run("ip", &["-o", "link", "show"]).lines().count()
    );
    assert_eq!(
        std::path::Path::new("/etc/tunnelkeeper").exists(),
        had_etc,
        "bind mount point left on the host"
    );
}
