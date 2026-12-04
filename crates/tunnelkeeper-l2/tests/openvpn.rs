//! L2: openvpn2 (bundled) under launchd vs a local openvpn server fake.
//! Root; run via ci/l2/run.sh.
#![cfg(target_os = "macos")]
#![forbid(unsafe_code)]

use std::path::Path;
use std::time::Duration;

use tunnelkeeper_api::wire::{FailReason, TunnelId, TunnelState};
use tunnelkeeper_l1::cmd::{eventually, output, run};
use tunnelkeeper_l1::drive::{Answers, Driver};
use tunnelkeeper_l1::journal;
use tunnelkeeper_l2::daemon::{SOCKET, STATE};
use tunnelkeeper_l2::host;
use tunnelkeeper_l2::lab::GATEWAY;
use tunnelkeeper_l2::{Lab, Openvpn};
use tunnelkeeper_platform::Applied;

const USER: &str = "alice";
/// Distinctive, so the V5 scan cannot hit it by chance.
const PASS: &str = "l2-secret-Zq7vXw3p";
const UP: Duration = Duration::from_secs(45);
const FULL: &str = "routes = [\"0.0.0.0/0\"]";

fn fake() -> Lab<Openvpn> {
    Lab::openvpn(USER, PASS)
}

fn profile(lab: &Lab<Openvpn>, extra: &str) -> String {
    format!(
        "version = 1\nprotocol = \"openvpn\"\n{extra}\n[openvpn]\nconfig = '''\n\
         client\ndev tun\nproto udp\nremote {GATEWAY} 1194\nnobind\nauth-user-pass\n\
         remote-cert-tls server\nverify-x509-name server name\n<ca>\n{}</ca>\n'''\n",
        lab.fake.ca()
    )
}

fn creds() -> Answers {
    Answers::new(&[("username", USER), ("password", PASS)])
}

async fn driver(lab: &Lab<Openvpn>) -> Driver {
    Driver::with_client(lab.daemon.client().await)
}

/// The utun the Daemon journalled.
fn journalled_tun() -> String {
    let tuns: Vec<String> = journal::live(Path::new(STATE))
        .into_iter()
        .filter_map(|a| match a {
            Applied::Tun { name } => Some(name),
            _ => None,
        })
        .collect();
    assert_eq!(tuns.len(), 1, "{tuns:?}");
    tuns[0].clone()
}

async fn up(lab: &Lab<Openvpn>, d: &mut Driver, extra: &str) -> (TunnelId, String) {
    d.put_profile("ovpn", &profile(lab, extra)).await;
    let id = d.connect("ovpn").await;
    d.until_state(&id, &creds(), UP, TunnelState::Up).await;
    (id, journalled_tun())
}

/// Split: pushed route into our utun, pushed domain as match-domain in the
/// dynamic store; disconnect reverts all of it.
#[tokio::test]
#[ignore = "L2: root"]
async fn openvpn_split_up() {
    let lab = fake();
    let base = lab.state();
    let mut d = driver(&lab).await;
    let (id, tun) = up(&lab, &mut d, "").await;
    assert!(d.tunnel(&id).unwrap().warnings.is_empty());
    let nobody: u32 = run("id", &["-u", "nobody"]).trim().parse().unwrap();
    let engines = lab.daemon.engines_named("openvpn");
    assert_eq!(engines.len(), 1, "{engines:?}");
    assert_eq!(engines[0].1, nobody, "T24 priv drop");
    assert_eq!(host::route_dev("10.9.0.7").as_deref(), Some(tun.as_str()));
    assert_ne!(host::route_dev("192.0.2.1").as_deref(), Some(tun.as_str()));
    let dns = host::scutil_show(&format!("State:/Network/Service/tunnelkeeper-{tun}/DNS"));
    assert!(
        dns.contains("10.8.0.53") && dns.contains("corp.test"),
        "{dns}"
    );
    d.disconnect(&id).await;
    d.until_removed(&id, Duration::from_secs(15)).await;
    lab.until_state(&base, Duration::from_secs(10));
}

/// V5: no file the Daemon or its Engines wrote holds the password: runtime,
/// state, profiles, Engine copy dirs, launchd log, temp dirs. While up and
/// after.
#[tokio::test]
#[ignore = "L2: root"]
async fn no_secrets_on_disk() {
    let lab = fake();
    let mut d = driver(&lab).await;
    let (id, _) = up(&lab, &mut d, "").await;
    // Positive control: the scanner finds the value where it is.
    for control in [
        "/var/run/tunnelkeeper/l2-control",
        "/private/tmp/tk-l2-control",
    ] {
        std::fs::write(control, format!("x{PASS}x")).unwrap();
        let hits = lab.daemon.secrets_on_disk(&[PASS]);
        std::fs::remove_file(control).unwrap();
        assert_eq!(hits.len(), 1, "{control}: {hits:?}");
    }
    assert!(lab.daemon.files_scanned() >= 3, "scan saw too little");
    assert_eq!(lab.daemon.secrets_on_disk(&[PASS]), vec![], "while up");
    d.disconnect(&id).await;
    d.until_removed(&id, Duration::from_secs(15)).await;
    assert_eq!(
        lab.daemon.secrets_on_disk(&[PASS]),
        vec![],
        "after disconnect"
    );
}

/// V1: kill -9 the Daemon mid-Tunnel (Split: routes, DNS). launchd stops the
/// process group, so the Engine (and its utun) dies; launchd restarts the
/// Daemon, which reverts what the journal holds; Tunnels = 0.
#[tokio::test]
#[ignore = "L2: root"]
async fn journal_cleanup_after_kill9() {
    let lab = fake();
    let base = lab.state();
    let mut d = driver(&lab).await;
    let (_, _) = up(&lab, &mut d, "").await;
    let engines = lab.daemon.engines_named("openvpn");
    assert_eq!(engines.len(), 1, "{engines:?}");
    assert!(!journal::live(Path::new(STATE)).is_empty());
    assert!(!host::services().is_empty());
    drop(d);
    lab.daemon.kill9_and_wait_restart();
    eventually("Engine gone with the job", Duration::from_secs(10), || {
        !output("kill", &["-0", &engines[0].0.to_string()])
            .status
            .success()
    });
    lab.until_state(&base, Duration::from_secs(10));
    let c = lab.daemon.client().await;
    assert_eq!(c.mirror().tunnels().count(), 0);
    assert!(journal::live(Path::new(STATE)).is_empty());
    assert!(
        lab.daemon
            .log()
            .lines()
            .any(|l| l.contains("earlier run reverted") && !l.contains("reverted=0")),
        "nothing was left to revert: the test proves nothing\n{}",
        lab.daemon.log()
    );
}

/// V38: SIGTERM (what an uninstall sends) tears every Tunnel down before the
/// Daemon exits. `launchctl bootout` stops the job without a restart, so
/// everything asserted is the stopped Daemon's own teardown, not the next
/// start's journal revert (V1).
#[tokio::test]
#[ignore = "L2: root"]
async fn sigterm_teardown() {
    let lab = fake();
    let base = lab.state();
    let mut d = driver(&lab).await;
    let (_, _) = up(&lab, &mut d, "").await;
    let engines = lab.daemon.engines_named("openvpn");
    assert_eq!(engines.len(), 1, "{engines:?}");
    assert!(!journal::live(Path::new(STATE)).is_empty());
    assert!(!host::services().is_empty());
    drop(d);
    lab.daemon.bootout_and_wait_exit();
    // Only a second Daemon could have reverted for this one.
    assert!(
        std::os::unix::net::UnixStream::connect(SOCKET).is_err(),
        "a Daemon is up again"
    );
    // Teardown waits for every Engine to exit before the Daemon does.
    assert!(
        !output("kill", &["-0", &engines[0].0.to_string()])
            .status
            .success(),
        "Engine outlived the Daemon"
    );
    assert_eq!(lab.state(), base, "host not back to baseline");
    assert_eq!(journal::live(Path::new(STATE)), vec![]);
    let log = lab.daemon.log();
    let stopped: Vec<&str> = log.lines().filter(|l| l.contains("stopped")).collect();
    assert_eq!(stopped.len(), 1, "{log}");
    assert!(
        stopped[0].contains("reverted=0")
            && stopped[0].contains("kept=0")
            && stopped[0].contains("drained=true"),
        "{log}"
    );
    // A leftover Engine would die with the launchd job anyway: only the log
    // tells an Engine the Daemon stopped from one killed after it.
    let exits: Vec<&str> = log
        .lines()
        .filter(|l| l.contains("Engine exited"))
        .collect();
    assert_eq!(exits.len(), 1, "{log}");
    assert!(
        exits[0].contains("requested: true") && !exits[0].contains("signal: Some(9)"),
        "{log}"
    );
    assert!(!log.contains("teardown unfinished"), "{log}");
    // One start only: no later Daemon reverted for this one.
    assert_eq!(log.matches("earlier run reverted").count(), 1, "{log}");
}

/// V3: rejected once -> `auth_failed`, exactly one attempt.
#[tokio::test]
#[ignore = "L2: root"]
async fn no_retry_after_auth_failure() {
    let lab = fake();
    let base = lab.state();
    lab.fake.reject_next();
    let mut d = driver(&lab).await;
    d.put_profile("ovpn", &profile(&lab, "")).await;
    let id = d.connect("ovpn").await;
    let t = d
        .until(&id, &creds(), UP, |t| t.state == TunnelState::Failed)
        .await;
    assert_eq!(t.reason, Some(FailReason::AuthFailed), "{t:?}");
    d.settle(Duration::from_secs(10)).await;
    assert_eq!(lab.fake.attempts(), 1, "Gateway saw a retry");
    lab.until_state(&base, Duration::from_secs(10));
}

/// V21: IPv4-only Full blackholes ::/0 into the tun (two /1 halves);
/// `ipv6_leak = "allow"` and Split leave IPv6 alone.
#[tokio::test]
#[ignore = "L2: root"]
async fn ipv6_blackhole() {
    let lab = fake();
    let base = lab.state();
    let mut d = driver(&lab).await;
    for (extra, blackhole) in [
        (FULL.to_owned(), true),
        (format!("{FULL}\nipv6_leak = \"allow\""), false),
        (String::new(), false),
    ] {
        let (id, tun) = up(&lab, &mut d, &extra).await;
        let dev = host::route_dev("2001:db8::1");
        if blackhole {
            assert_eq!(dev.as_deref(), Some(tun.as_str()), "{extra:?}");
        } else {
            assert_ne!(dev.as_deref(), Some(tun.as_str()), "{extra:?}");
            let added: Vec<_> = lab
                .state()
                .routes
                .difference(&base.routes)
                .filter(|r| r.0.contains(':'))
                .cloned()
                .collect();
            assert!(added.is_empty(), "{extra:?} touched IPv6: {added:#?}");
        }
        d.disconnect(&id).await;
        d.until_removed(&id, Duration::from_secs(15)).await;
        lab.until_state(&base, Duration::from_secs(10));
    }
}

/// V23: while `reconnecting` routes + DNS stay as they were, back `up`
/// without a gap; a reconnect the Gateway rejects reverts.
#[tokio::test]
#[ignore = "L2: root"]
async fn reconnect_holds_routes() {
    let lab = fake();
    let base = lab.state();
    let mut d = driver(&lab).await;
    let (id, tun) = up(&lab, &mut d, FULL).await;
    let applied = lab.state();
    let key = format!("State:/Network/Service/tunnelkeeper-{tun}/DNS");
    let dns = host::scutil_show(&key);
    assert!(dns.contains("10.8.0.53"), "{dns}");
    for reject in [false, true] {
        lab.fake.reachable(false);
        d.until_state(
            &id,
            &creds(),
            Duration::from_secs(40),
            TunnelState::Reconnecting,
        )
        .await;
        for _ in 0..20 {
            assert_eq!(lab.state(), applied, "changed while reconnecting");
            assert_eq!(host::scutil_show(&key), dns);
            std::thread::sleep(Duration::from_millis(100));
        }
        if reject {
            lab.fake.reject_next();
        }
        lab.fake.reachable(true);
        if reject {
            let t = d
                .until(&id, &creds(), UP, |t| t.state == TunnelState::Failed)
                .await;
            assert_eq!(t.reason, Some(FailReason::AuthFailed), "{t:?}");
        } else {
            d.until_state(&id, &creds(), UP, TunnelState::Up).await;
            assert_eq!(lab.state(), applied);
        }
    }
    lab.until_state(&base, Duration::from_secs(10));
}

/// V2: with a Full Tunnel up every new route goes into our utun (the pin is
/// skipped: lo0 Gateway) and the only new services are ours; no other
/// interface appeared.
#[tokio::test]
#[ignore = "L2: root"]
async fn engines_apply_nothing() {
    let lab = fake();
    let base = lab.state();
    let mut d = driver(&lab).await;
    let (_, tun) = up(&lab, &mut d, FULL).await;
    let live = journal::live(Path::new(STATE));
    let mut dests: Vec<String> = Vec::new();
    for a in &live {
        match a {
            Applied::Route(r) if r.dest.prefix_len() == 0 => {
                let halves: [&str; 2] = if r.dest.addr().is_ipv4() {
                    ["0/1", "128.0/1"]
                } else {
                    ["::/1", "8000::/1"]
                };
                dests.extend(halves.map(str::to_owned));
            }
            Applied::Dns { iface } => assert_eq!(*iface, tun),
            Applied::Tun { name } => assert_eq!(*name, tun),
            _ => {}
        }
    }
    assert!(dests.len() >= 4, "journal holds /0 and ::/0: {live:#?}");
    let now = lab.state();
    let links: Vec<_> = now.links.difference(&base.links).collect();
    assert_eq!(links, [&tun]);
    for r in now.routes.difference(&base.routes) {
        assert_eq!(
            r.2, tun,
            "route not into our utun: {r:?}\njournal {live:#?}"
        );
        assert!(
            // OverridePrimary (journalled Dns): configd puts its default on our utun.
            dests.contains(&r.0) || r.0.contains("10.8.0") || r.0 == "default",
            "route not applied by the Daemon: {r:?}\njournal {live:#?}"
        );
    }
    assert!(
        now.services.iter().all(|s| s.contains(&tun)),
        "{:?}",
        now.services
    );
}

/// V34: Engine killed -> `failed engine_crashed`, routes + DNS + utun
/// reverted at once.
#[tokio::test]
#[ignore = "L2: root"]
async fn engine_crash_cleanup() {
    let lab = fake();
    let base = lab.state();
    let mut d = driver(&lab).await;
    let (id, _) = up(&lab, &mut d, FULL).await;
    let pids = lab.daemon.engines_named("openvpn");
    assert_eq!(pids.len(), 1);
    run("kill", &["-9", &pids[0].0.to_string()]);
    let t = d
        .until(&id, &creds(), Duration::from_secs(10), |t| {
            t.state == TunnelState::Failed
        })
        .await;
    assert_eq!(t.reason, Some(FailReason::EngineCrashed), "{t:?}");
    lab.until_state(&base, Duration::from_secs(10));
}
