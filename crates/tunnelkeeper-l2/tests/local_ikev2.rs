//! L2 (local macOS 27 only, T44): charon (bundled) vs the L1 strongSwan
//! IKEv2 responder in a container on a Gateway host on the LAN, reached
//! through the uplink router (ci/l2/local.sh sets it up; `TK_L2_REMOTE`).
//! Root; ci/l2/run.sh skips this file without `TK_L2_REMOTE`.
#![cfg(target_os = "macos")]
#![forbid(unsafe_code)]

use std::path::Path;
use std::time::Duration;

use tunnelkeeper_api::wire::{Engine, EngineState, Event, FailReason, TunnelState};
use tunnelkeeper_l1::cmd::{eventually, output, run};
use tunnelkeeper_l1::drive::{Answers, Driver};
use tunnelkeeper_l1::journal;
use tunnelkeeper_l2::Lab;
use tunnelkeeper_l2::daemon::STATE;
use tunnelkeeper_l2::host::{self, NetState};
use tunnelkeeper_platform::Applied;

const USER: &str = "alice";
const PASS: &str = "l2-secret-Ev2mK8rT";
const PSK: &str = "l2-psk-Wd4nB6yQ";
const UP: Duration = Duration::from_secs(45);

fn profile(gw: &str, remote_id: &str, routes: &[&str], domain: &str) -> String {
    let routes: Vec<String> = routes.iter().map(|r| format!("\"{r}\"")).collect();
    format!(
        "version = 1\nprotocol = \"ipsec\"\ngateway = \"{gw}\"\nroutes = [{}]\n\
         dns_domains = [\"{domain}\"]\n[ipsec]\nike = \"v2\"\nauth = \"psk+eap\"\n\
         ike_proposals = [\"aes256-sha256-ecp256\"]\nesp_proposals = [\"aes256-sha256\"]\n\
         remote_id = \"{remote_id}\"\n",
        routes.join(", "),
    )
}

fn creds() -> Answers {
    Answers::new(&[("psk", PSK), ("username", USER), ("password", PASS)])
}

/// The Daemon's Gateway pin: a host route to `gw` through a router.
fn pinned(s: &NetState, gw: &str) -> bool {
    s.routes
        .iter()
        .any(|(dest, via, _)| dest == gw && !via.starts_with("link#"))
}

fn tuns() -> Vec<String> {
    journal::live(Path::new(STATE))
        .into_iter()
        .filter_map(|a| match a {
            Applied::Tun { name } => Some(name),
            _ => None,
        })
        .collect()
}

/// Up: VIP + route + split DNS, and traffic through ESP to a host behind
/// the Gateway (kernel SPD matches by VIP source, §C.arch). The pin is real
/// here: the Gateway is not local.
#[tokio::test]
#[ignore = "L2: root, local"]
async fn ikev2_psk_eap_up() {
    let (lab, gw) = Lab::remote();
    let base = lab.state();
    let mut d = Driver::with_client(lab.daemon.client().await);
    d.put_profile(
        "v2",
        &profile(&gw, "gw.l1.test", &["10.10.0.0/24"], "corp.test"),
    )
    .await;
    let id = d.connect("v2").await;
    d.until_state(&id, &creds(), UP, TunnelState::Up).await;
    let t = tuns();
    assert_eq!(t.len(), 1, "{t:?}");
    assert!(pinned(&lab.state(), &gw), "no Gateway pin");
    assert_eq!(host::route_dev("10.10.0.7").as_deref(), Some(t[0].as_str()));
    let ifc = run("ifconfig", &[&t[0]]);
    assert!(ifc.contains("inet 10.20.0."), "VIP from the pool: {ifc}");
    let ping = output("ping", &["-c", "2", "-t", "6", "10.10.0.1"]);
    assert!(
        ping.status.success(),
        "no traffic through the IPsec tunnel: {}",
        String::from_utf8_lossy(&ping.stdout)
    );
    d.disconnect(&id).await;
    d.until_removed(&id, Duration::from_secs(15)).await;
    lab.until_state(&base, Duration::from_secs(10));
}

/// V20: a route outside the negotiated selectors fails the Tunnel.
#[tokio::test]
#[ignore = "L2: root, local"]
async fn routes_outside_policy() {
    let (lab, gw) = Lab::remote();
    let base = lab.state();
    let mut d = Driver::with_client(lab.daemon.client().await);
    let p = profile(
        &gw,
        "gw.l1.test",
        &["10.10.0.0/24", "10.99.0.0/24"],
        "corp.test",
    );
    d.put_profile("v2", &p).await;
    let id = d.connect("v2").await;
    let t = d
        .until(&id, &creds(), UP, |t| t.state == TunnelState::Failed)
        .await;
    assert_eq!(t.reason, Some(FailReason::RoutesOutsidePolicy), "{t:?}");
    assert!(!d.states(&id).contains(&TunnelState::Up));
    lab.until_state(&base, Duration::from_secs(10));
}

/// V34: charon crash -> every Tunnel on it `engine_crashed`, one event.
#[tokio::test]
#[ignore = "L2: root, local"]
async fn charon_crash_fails_all_its_tunnels() {
    let (lab, gw) = Lab::remote();
    let base = lab.state();
    let mut d = Driver::with_client(lab.daemon.client().await);
    d.put_profile(
        "a",
        &profile(&gw, "gw.l1.test", &["10.10.0.0/24"], "corp.test"),
    )
    .await;
    d.put_profile(
        "b",
        &profile(&gw, "gw2.l1.test", &["10.11.0.0/24"], "other.test"),
    )
    .await;
    let a = d.connect("a").await;
    d.until_state(&a, &creds(), UP, TunnelState::Up).await;
    let b = d.connect("b").await;
    d.until_state(&b, &creds(), UP, TunnelState::Up).await;
    let charon = lab.daemon.engines_named("charon");
    assert_eq!(charon.len(), 1, "one charon for both: {charon:?}");
    run("kill", &["-9", &charon[0].0.to_string()]);
    for id in [&a, &b] {
        let t = d
            .until(id, &Answers::default(), Duration::from_secs(10), |t| {
                t.state == TunnelState::Failed
            })
            .await;
        assert_eq!(t.reason, Some(FailReason::EngineCrashed), "{t:?}");
    }
    let crashes: Vec<_> = d
        .history
        .iter()
        .filter_map(|e| match e {
            Event::Engine {
                engine: Engine::Charon,
                state: EngineState::Crashed,
                tunnels,
            } => Some(tunnels.len()),
            _ => None,
        })
        .collect();
    assert_eq!(crashes, [2], "one event lists both");
    lab.until_state(&base, Duration::from_secs(10));
}

/// V1: kill -9 the Daemon mid-Tunnel against a Gateway that is not local: the
/// Gateway pin is reverted with the rest (the hosted fakes sit on lo0, where
/// the Daemon skips the pin, so only this test sees one).
#[tokio::test]
#[ignore = "L2: root, local"]
async fn gateway_pin_reverted_after_kill9() {
    let (lab, gw) = Lab::remote();
    let base = lab.state();
    assert!(!pinned(&base, &gw), "pin before the test: {base:?}");
    let mut d = Driver::with_client(lab.daemon.client().await);
    d.put_profile(
        "v2",
        &profile(&gw, "gw.l1.test", &["10.10.0.0/24"], "corp.test"),
    )
    .await;
    let id = d.connect("v2").await;
    d.until_state(&id, &creds(), UP, TunnelState::Up).await;
    assert!(
        pinned(&lab.state(), &gw),
        "no Gateway pin while up: the test proves nothing"
    );
    let charon = lab.daemon.engines_named("charon");
    assert_eq!(charon.len(), 1, "{charon:?}");
    drop(d);
    lab.daemon.kill9_and_wait_restart();
    eventually("charon gone with the job", Duration::from_secs(10), || {
        !output("kill", &["-0", &charon[0].0.to_string()])
            .status
            .success()
    });
    lab.until_state(&base, Duration::from_secs(10));
    let c = lab.daemon.client().await;
    assert_eq!(c.mirror().tunnels().count(), 0);
    assert!(journal::live(Path::new(STATE)).is_empty());
}
