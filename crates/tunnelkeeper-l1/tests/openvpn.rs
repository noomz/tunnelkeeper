//! L1: openvpn2 (bundled) vs the OpenVPN community fake
//! (`ci/l1/fakes/openvpn`). Root; run via ci/l1/run.sh.
#![cfg(target_os = "linux")]
#![forbid(unsafe_code)]

use std::path::Path;
use std::time::Duration;

use tunnelkeeper_api::wire::{FailReason, TunnelState};
use tunnelkeeper_l1::Lab;
use tunnelkeeper_l1::cmd::{eventually, poll};
use tunnelkeeper_l1::drive::{Answers, Driver};
use tunnelkeeper_l1::lab::GATEWAY;
use tunnelkeeper_platform::Applied;

const USER: &str = "alice";
/// Distinctive, so the V5 scan cannot hit it by chance.
const PASS: &str = "l1-secret-Zq7vXw3p";
const UP: Duration = Duration::from_secs(45);
const FULL: &str = "routes = [\"0.0.0.0/0\"]";

fn fake() -> Lab {
    let lab = Lab::new("openvpn", &[("FAKE_USER", USER), ("FAKE_PASS", PASS)], &[]);
    lab.fake
        .wait_log("Initialization Sequence Completed", Duration::from_secs(30));
    lab
}

/// Profile TOML for the fake; `extra` = top-level keys (routes, ...).
fn profile(lab: &Lab, extra: &str) -> String {
    let ca = lab.fake.read("/fake/pki/ca.crt");
    format!(
        "version = 1\nprotocol = \"openvpn\"\n{extra}\n[openvpn]\nconfig = '''\n\
         client\ndev tun\nproto udp\nremote {GATEWAY} 1194\nnobind\nauth-user-pass\n\
         remote-cert-tls server\nverify-x509-name server name\n<ca>\n{ca}</ca>\n'''\n"
    )
}

fn creds() -> Answers {
    Answers::new(&[("username", USER), ("password", PASS)])
}

fn attempts(lab: &Lab) -> usize {
    lab.fake.read("/fake/attempts").lines().count()
}

/// Puts `ovpn` with `extra`, connects, answers, waits for `up`.
async fn up(lab: &Lab, d: &mut Driver, extra: &str) -> (tunnelkeeper_api::wire::TunnelId, String) {
    d.put_profile("ovpn", &profile(lab, extra)).await;
    let id = d.connect("ovpn").await;
    d.until_state(&id, &creds(), UP, TunnelState::Up).await;
    let tuns = lab.net.tuns();
    assert_eq!(tuns.len(), 1, "{tuns:?}");
    (id, tuns[0].clone())
}

fn has_route(routes: &[String], prefix: &str, dev: &str) -> bool {
    routes
        .iter()
        .any(|r| r.starts_with(&format!("{prefix} ")) && r.contains(&format!("dev {dev} ")))
}

/// Split: pushed route into our tun, pushed domain as match-domain in
/// resolved; disconnect reverts all of it.
#[tokio::test]
#[ignore = "L1: root"]
async fn openvpn_split_up() {
    let lab = fake();
    let base = lab.state();
    let mut d = Driver::new(&lab.daemon).await;
    let (id, tun) = up(&lab, &mut d, "").await;
    assert!(d.tunnel(&id).unwrap().warnings.is_empty());
    // T24 priv drop: once up, openvpn runs as nobody.
    let pid = lab.daemon.pids_named("openvpn")[0];
    let nobody: u32 = tunnelkeeper_l1::cmd::run("id", &["-u", "nobody"])
        .trim()
        .parse()
        .unwrap();
    assert_eq!(tunnelkeeper_l1::Daemon::uid_of(pid), nobody);
    assert_eq!(lab.net.route_dev("10.9.0.7").as_deref(), Some(tun.as_str()));
    assert_eq!(
        lab.net.route_dev("192.0.2.1").as_deref(),
        Some("up0"),
        "split keeps default"
    );
    let dns = lab.daemon.link_dns(&lab.net, &tun);
    assert_eq!(dns.servers, ["10.8.0.53"], "{dns:?}");
    assert!(dns.domains.contains(&("corp.test".into(), true)), "{dns:?}");
    assert!(!dns.default_route, "{dns:?}");
    d.disconnect(&id).await;
    d.until_removed(&id, Duration::from_secs(15)).await;
    lab.until_state(&base, Duration::from_secs(5));
}

/// V3: the Gateway rejects once -> `failed auth_failed`, exactly one
/// attempt, no retry, no second prompt.
#[tokio::test]
#[ignore = "L1: root"]
async fn no_retry_after_auth_failure() {
    let lab = fake();
    let base = lab.state();
    lab.fake.sh("touch /fake/reject-next");
    let mut d = Driver::new(&lab.daemon).await;
    d.put_profile("ovpn", &profile(&lab, "")).await;
    let id = d.connect("ovpn").await;
    let t = d
        .until(&id, &creds(), UP, |t| t.state == TunnelState::Failed)
        .await;
    assert_eq!(t.reason, Some(FailReason::AuthFailed), "{t:?}");
    // Longer than the first backoff step and the server's delayed exit.
    d.settle(Duration::from_secs(10)).await;
    assert_eq!(attempts(&lab), 1, "Gateway saw a retry");
    assert_eq!(d.answered.len(), 1, "asked again: {:?}", d.answered);
    assert!(
        !d.states(&id).contains(&TunnelState::Reconnecting),
        "{:?}",
        d.states(&id)
    );
    assert_eq!(d.tunnel(&id).map(|t| t.state), Some(TunnelState::Failed));
    lab.until_state(&base, Duration::from_secs(5));
}

/// V5: no file the Daemon or its Engines wrote holds the password: run
/// dir (Engine configs, sockets), state (journal, epoch), profiles, tmp,
/// and the Daemon's own log. Scanned while up and after disconnect.
#[tokio::test]
#[ignore = "L1: root"]
async fn no_secrets_on_disk() {
    let lab = fake();
    let mut d = Driver::new(&lab.daemon).await;
    let (id, _) = up(&lab, &mut d, FULL).await;
    let dir = &lab.daemon.dir;
    // Positive control: the scanner finds the value where it is.
    let control = dir.join("tmp/l1-control");
    std::fs::write(&control, format!("x{PASS}x")).unwrap();
    assert_eq!(tunnelkeeper_l1::scan::find(dir, &[PASS]).len(), 1);
    std::fs::remove_file(&control).unwrap();
    assert!(
        tunnelkeeper_l1::scan::count(dir) >= 3,
        "scan saw too little"
    );
    assert_eq!(
        tunnelkeeper_l1::scan::find(dir, &[PASS]),
        vec![],
        "while up"
    );
    d.disconnect(&id).await;
    d.until_removed(&id, Duration::from_secs(15)).await;
    assert_eq!(
        tunnelkeeper_l1::scan::find(dir, &[PASS]),
        vec![],
        "after disconnect"
    );
}

/// V1: kill -9 the Daemon mid-Tunnel (Full: halves, pin, IPv6 blackhole,
/// DNS). systemd stops the cgroup, so the Engine dies with it; the tun and
/// routes stay behind until the next start reverts them; Tunnels = 0.
#[tokio::test]
#[ignore = "L1: root"]
async fn journal_cleanup_after_kill9() {
    let lab = fake();
    let base = lab.state();
    let mut d = Driver::new(&lab.daemon).await;
    let (_, tun) = up(&lab, &mut d, FULL).await;
    let engines = lab.daemon.pids_named("openvpn");
    assert_eq!(engines.len(), 1, "one openvpn in the cgroup");
    assert_eq!(
        lab.net.route_dev("192.0.2.1").as_deref(),
        Some(tun.as_str())
    );
    assert!(lab.daemon.link_dns(&lab.net, &tun).default_route);
    drop(d);
    lab.daemon.kill9();
    eventually(
        "Engine gone with the cgroup",
        Duration::from_secs(10),
        || {
            engines
                .iter()
                .all(|p| !Path::new(&format!("/proc/{p}")).exists())
        },
    );
    assert_ne!(
        lab.state(),
        base,
        "nothing left behind: the test proves nothing"
    );
    lab.daemon.restart();
    lab.until_state(&base, Duration::from_secs(10));
    let c = lab.daemon.client().await;
    assert_eq!(c.mirror().tunnels().count(), 0);
    assert!(tunnelkeeper_l1::journal::live(&lab.daemon.dir.join("state")).is_empty());
}

/// V38: SIGTERM to the Daemon mid-Tunnel (Full: halves, pin, IPv6
/// blackhole, DNS) tears everything down before it exits 0, without a
/// restart: Engine stopped, routes + DNS back to baseline, journal empty.
#[tokio::test]
#[ignore = "L1: root"]
async fn sigterm_teardown() {
    let lab = fake();
    let base = lab.state();
    let mut d = Driver::new(&lab.daemon).await;
    let (id, tun) = up(&lab, &mut d, FULL).await;
    let engines = lab.daemon.pids_named("openvpn");
    assert_eq!(engines.len(), 1, "one openvpn in the cgroup");
    assert_eq!(
        lab.net.route_dev("192.0.2.1").as_deref(),
        Some(tun.as_str())
    );
    assert!(lab.daemon.link_dns(&lab.net, &tun).default_route);
    assert_ne!(
        lab.state(),
        base,
        "nothing applied: the test proves nothing"
    );

    let exit = lab.daemon.stop_daemon();

    // Queued on the Client's stream before the Daemon closed it.
    d.until_removed(&id, Duration::from_secs(5)).await;
    assert!(
        !d.states(&id).contains(&TunnelState::Failed),
        "failed before removal: {:?}\n{}",
        d.history,
        lab.daemon.log()
    );
    assert!(
        exit.contains("Deactivated successfully") && !exit.contains("Failed"),
        "exit: {exit}\n{}",
        lab.daemon.log()
    );
    let log = lab.daemon.log();
    let stopped: Vec<&str> = log
        .lines()
        .filter(|l| l.contains("run: stopped "))
        .collect();
    assert_eq!(stopped.len(), 1, "{log}");
    assert!(
        ["reverted=0", "kept=0", "drained=true"]
            .iter()
            .all(|f| stopped[0].contains(f)),
        "{log}"
    );
    assert!(
        engines
            .iter()
            .all(|p| !Path::new(&format!("/proc/{p}")).exists()),
        "Engine outlived the Daemon"
    );
    assert!(lab.daemon.pids_named("openvpn").is_empty());
    lab.until_state(&base, Duration::from_secs(5));
    assert!(tunnelkeeper_l1::journal::live(&lab.daemon.dir.join("state")).is_empty());

    // The Daemon stopped it (requested), by SIGTERM: a SIGKILL would show
    // `signal: Some(9)` in the exit it logs.
    let exited: Vec<&str> = log
        .lines()
        .filter(|l| l.contains("Engine exited"))
        .collect();
    assert_eq!(exited.len(), 1, "{log}");
    assert!(exited[0].contains("requested: true"), "{log}");
    assert!(!exited[0].contains("signal: Some(9)"), "{log}");
}

/// V21: IPv4-only Full blackholes ::/0 into the tun (as two /1 halves);
/// `ipv6_leak = "allow"` and Split leave IPv6 alone.
#[tokio::test]
#[ignore = "L1: root"]
async fn ipv6_blackhole() {
    let lab = fake();
    let base = lab.state();
    let mut d = Driver::new(&lab.daemon).await;
    for (extra, blackhole) in [
        (FULL.to_owned(), true),
        (format!("{FULL}\nipv6_leak = \"allow\""), false),
        (String::new(), false),
    ] {
        let (id, tun) = up(&lab, &mut d, &extra).await;
        let v6 = lab.net.routes("-6");
        if blackhole {
            assert!(has_route(&v6, "::/1", &tun), "{v6:#?}");
            assert!(has_route(&v6, "8000::/1", &tun), "{v6:#?}");
            assert_eq!(
                lab.net.route_dev("2001:db8::1").as_deref(),
                Some(tun.as_str())
            );
        } else {
            let added: Vec<_> = v6.iter().filter(|r| !base.v6.contains(r)).collect();
            assert!(
                added.iter().all(|r| r.starts_with("fe80::/64 ")),
                "{extra:?} touched IPv6: {added:#?}"
            );
            assert_eq!(
                lab.net.route_dev("2001:db8::1").as_deref(),
                Some("up0"),
                "{extra:?}"
            );
        }
        d.disconnect(&id).await;
        d.until_removed(&id, Duration::from_secs(15)).await;
        lab.until_state(&base, Duration::from_secs(5));
    }
}

/// V23: while `reconnecting` routes + DNS stay exactly as they were; back
/// `up` without a gap; a reconnect that fails (Gateway rejects) reverts.
#[tokio::test]
#[ignore = "L1: root"]
async fn reconnect_holds_routes() {
    let lab = fake();
    let base = lab.state();
    let mut d = Driver::new(&lab.daemon).await;
    let (id, tun) = up(&lab, &mut d, FULL).await;
    let applied = lab.state();
    let dns = lab.daemon.link_dns(&lab.net, &tun);
    assert!(dns.default_route, "{dns:?}");

    lab.gateway_reachable(false);
    d.until_state(
        &id,
        &creds(),
        Duration::from_secs(40),
        TunnelState::Reconnecting,
    )
    .await;
    for _ in 0..20 {
        assert_eq!(lab.state(), applied, "changed while reconnecting");
        assert_eq!(lab.daemon.link_dns(&lab.net, &tun), dns);
        std::thread::sleep(Duration::from_millis(100));
    }
    lab.gateway_reachable(true);
    d.until_state(&id, &creds(), UP, TunnelState::Up).await;
    assert_eq!(lab.state(), applied);

    lab.gateway_reachable(false);
    d.until_state(
        &id,
        &creds(),
        Duration::from_secs(40),
        TunnelState::Reconnecting,
    )
    .await;
    lab.fake.sh("touch /fake/reject-next");
    lab.gateway_reachable(true);
    let t = d
        .until(&id, &creds(), UP, |t| t.state == TunnelState::Failed)
        .await;
    assert_eq!(t.reason, Some(FailReason::AuthFailed), "{t:?}");
    lab.until_state(&base, Duration::from_secs(5));
}

/// V41 (B46): the Gateway pushes another address (+ DNS) on reconnect.
/// openvpn would reopen its tun; the Daemon starts a fresh openvpn
/// instead, which logs in with the stored answer. The Tunnel goes
/// `reconnecting` -> `up` with the new address and DNS, the old address
/// gone, never `failed`, no second prompt.
#[tokio::test]
#[ignore = "L1: root"]
async fn pushed_change_on_restart_respawns() {
    let lab = fake();
    let base = lab.state();
    let mut d = Driver::new(&lab.daemon).await;
    let (id, tun) = up(&lab, &mut d, "").await;
    let addrs = || lab.net.ip(&["-4", "-o", "addr", "show", "dev", &tun]);
    let old = addrs();
    assert!(!old.contains("10.8.0.77/"), "{old}");
    assert_eq!(attempts(&lab), 1);

    lab.fake.sh("echo 10.8.0.77 > /fake/next-ip");
    lab.gateway_reachable(false);
    d.until_state(
        &id,
        &creds(),
        Duration::from_secs(40),
        TunnelState::Reconnecting,
    )
    .await;
    lab.gateway_reachable(true);
    d.until(&id, &creds(), UP, |t| {
        t.state == TunnelState::Up && addrs().contains("inet 10.8.0.77/24")
    })
    .await;
    let now = addrs();
    assert_eq!(
        now.matches(" inet ").count(),
        1,
        "old address reverted: {now}"
    );
    let dns = lab.daemon.link_dns(&lab.net, &tun);
    assert!(dns.servers.iter().any(|s| s == "10.8.0.54"), "{dns:?}");
    assert_eq!(lab.net.route_dev("10.9.0.7").as_deref(), Some(tun.as_str()));
    let log = lab.daemon.log();
    assert!(log.contains("starting a fresh openvpn"), "respawn path");
    // Old openvpn on reconnect + the fresh one: both with the stored answer.
    assert_eq!(attempts(&lab), 3);
    let states = d.states(&id);
    assert!(!states.contains(&TunnelState::Failed), "{states:?}");
    assert_eq!(
        states
            .iter()
            .filter(|s| **s == TunnelState::NeedsInput)
            .count(),
        1,
        "one prompt, at first connect: {states:?}"
    );
    assert_eq!(lab.daemon.pids_named("openvpn").len(), 1);

    d.disconnect(&id).await;
    d.until_removed(&id, Duration::from_secs(15)).await;
    lab.until_state(&base, Duration::from_secs(5));
}

/// V2: with a Full Tunnel up, every change in the client netns is one the
/// Daemon journalled: static routes it added, kernel routes on its own
/// tun, its tun, DNS only on its tun. openvpn (`-noexec`) adds nothing.
#[tokio::test]
#[ignore = "L1: root"]
async fn engines_apply_nothing() {
    let lab = fake();
    let base = lab.state();
    let mut d = Driver::new(&lab.daemon).await;
    let (_, tun) = up(&lab, &mut d, FULL).await;
    let live = tunnelkeeper_l1::journal::live(&lab.daemon.dir.join("state"));
    let mut dests: Vec<String> = Vec::new();
    let mut tuns: Vec<String> = Vec::new();
    let mut dns: Vec<String> = Vec::new();
    for a in &live {
        match a {
            Applied::Tun { name } => tuns.push(name.clone()),
            Applied::Route(r) => {
                let net = r.dest;
                if net.prefix_len() == 0 {
                    // /0 goes in as two /1 halves.
                    let halves: Vec<String> = if net.addr().is_ipv4() {
                        vec!["0.0.0.0/1".into(), "128.0.0.0/1".into()]
                    } else {
                        vec!["::/1".into(), "8000::/1".into()]
                    };
                    dests.extend(halves);
                } else if net.prefix_len() == net.max_prefix_len() {
                    dests.push(net.addr().to_string());
                } else {
                    dests.push(net.to_string());
                }
            }
            Applied::Dns { iface } => dns.push(iface.clone()),
            Applied::Address(_) => {}
        }
    }
    assert_eq!(tuns, std::slice::from_ref(&tun));
    assert_eq!(dns, std::slice::from_ref(&tun));
    let now = lab.state();
    let added_links: Vec<_> = now
        .links
        .iter()
        .filter(|l| !base.links.contains(l))
        .collect();
    assert_eq!(added_links, [&tun]);
    for r in now
        .v4
        .iter()
        .chain(&now.v6)
        .filter(|r| !base.v4.contains(r) && !base.v6.contains(r))
    {
        let dest = r.split_whitespace().next().unwrap();
        let ours = r.contains("proto static") && dests.iter().any(|d| d == dest);
        let kernel_on_tun = r.contains("proto kernel") && r.contains(&format!("dev {tun} "));
        assert!(
            ours || kernel_on_tun,
            "route not applied by the Daemon: {r}\njournal: {live:#?}"
        );
    }
    assert!(!poll(Duration::from_millis(300), || lab
        .net
        .routes("-4")
        .len()
        != now.v4.len()));
    assert_eq!(
        lab.daemon.link_dns(&lab.net, "up0"),
        Default::default(),
        "DNS on the uplink"
    );
}

/// An Engine that ignores its stop (frozen) is killed after the grace:
/// the Tunnel goes, routes revert. The Engine runs as nobody by then, so
/// the Daemon's signals need CAP_KILL under the unit (B26).
#[tokio::test]
#[ignore = "L1: root"]
async fn engine_stop_escalates_to_kill() {
    let lab = fake();
    let base = lab.state();
    let mut d = Driver::new(&lab.daemon).await;
    let (id, _) = up(&lab, &mut d, FULL).await;
    let pid = lab.daemon.pids_named("openvpn")[0].to_string();
    tunnelkeeper_l1::cmd::run("kill", &["-STOP", &pid]);
    d.disconnect(&id).await;
    d.until_removed(&id, Duration::from_secs(20)).await;
    lab.until_state(&base, Duration::from_secs(3));
    // SIGTERM, 5 s grace, SIGKILL (§C.arch launcher).
    eventually(
        "frozen Engine killed after the grace",
        Duration::from_secs(15),
        || !Path::new(&format!("/proc/{pid}")).exists(),
    );
}

/// V34: Engine killed -> `failed engine_crashed`, routes + DNS + tun
/// reverted at once.
#[tokio::test]
#[ignore = "L1: root"]
async fn engine_crash_cleanup() {
    let lab = fake();
    let base = lab.state();
    let mut d = Driver::new(&lab.daemon).await;
    let (id, _) = up(&lab, &mut d, FULL).await;
    let pids = lab.daemon.pids_named("openvpn");
    assert_eq!(pids.len(), 1);
    tunnelkeeper_l1::cmd::run("kill", &["-9", &pids[0].to_string()]);
    let t = d
        .until(&id, &creds(), Duration::from_secs(10), |t| {
            t.state == TunnelState::Failed
        })
        .await;
    assert_eq!(t.reason, Some(FailReason::EngineCrashed), "{t:?}");
    lab.until_state(&base, Duration::from_secs(3));
}
