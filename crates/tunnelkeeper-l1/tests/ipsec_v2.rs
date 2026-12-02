//! L1: charon (bundled) vs a strongSwan IKEv2 responder, PSK (Gateway) +
//! EAP-MSCHAPv2 (user) (`ci/l1/fakes/strongswan`). Root; run via ci/l1/run.sh.
#![cfg(target_os = "linux")]
#![forbid(unsafe_code)]

use std::time::Duration;

use tunnelkeeper_api::wire::{Engine, EngineState, Event, FailReason, TunnelState};
use tunnelkeeper_l1::Lab;
use tunnelkeeper_l1::drive::{Answers, Driver};
use tunnelkeeper_l1::lab::GATEWAY;

const USER: &str = "alice";
const PASS: &str = "l1-secret-Ev2mK8rT";
const PSK: &str = "l1-psk-Wd4nB6yQ";
const UP: Duration = Duration::from_secs(45);

fn fake() -> Lab {
    let lab = Lab::new(
        "strongswan",
        &[("FAKE_USER", USER), ("FAKE_PASS", PASS), ("FAKE_PSK", PSK)],
        &[],
    );
    lab.fake
        .wait_log("L1 responder ready", Duration::from_secs(30));
    lab
}

fn profile(routes: &[&str]) -> String {
    profile_for("gw.l1.test", routes, "corp.test")
}

/// `remote_id` picks the Gateway identity (the fake has gw + gw2); two
/// live Tunnels also need distinct match-domains (V18).
fn profile_for(remote_id: &str, routes: &[&str], domain: &str) -> String {
    let routes: Vec<String> = routes.iter().map(|r| format!("\"{r}\"")).collect();
    format!(
        "version = 1\nprotocol = \"ipsec\"\ngateway = \"{GATEWAY}\"\nroutes = [{}]\n\
         dns_domains = [\"{domain}\"]\n[ipsec]\nike = \"v2\"\nauth = \"psk+eap\"\n\
         ike_proposals = [\"aes256-sha256-ecp256\"]\nesp_proposals = [\"aes256-sha256\"]\n\
         remote_id = \"{remote_id}\"\n",
        routes.join(", "),
    )
}

fn creds(pass: &str) -> Answers {
    Answers::new(&[("psk", PSK), ("username", USER), ("password", pass)])
}

/// IKE_SA_INIT requests the responder has seen.
fn ike_inits(lab: &Lab) -> usize {
    lab.fake
        .logs()
        .matches("parsed IKE_SA_INIT request")
        .count()
}

/// Up: VIP + route + split DNS from the Gateway, and traffic flows through
/// ESP to a host behind it (policy-based tun on Linux, §C.arch).
#[tokio::test]
#[ignore = "L1: root"]
async fn ikev2_psk_eap_up() {
    let lab = fake();
    let base = lab.state();
    let mut d = Driver::new(&lab.daemon).await;
    d.put_profile("v2", &profile(&["10.10.0.0/24"])).await;
    let id = d.connect("v2").await;
    d.until_state(&id, &creds(PASS), UP, TunnelState::Up).await;
    let tuns = lab.net.tuns();
    assert_eq!(tuns.len(), 1, "{tuns:?}");
    let tun = &tuns[0];
    assert_eq!(
        lab.net.route_dev("10.10.0.7").as_deref(),
        Some(tun.as_str())
    );
    let addrs = lab.net.ip(&["-o", "addr", "show", "dev", tun]);
    assert!(
        addrs.contains("inet 10.20.0."),
        "VIP from the pool: {addrs}"
    );
    let dns = lab.daemon.link_dns(&lab.net, tun);
    assert_eq!(dns.servers, ["10.20.0.53"], "{dns:?}");
    assert!(dns.domains.contains(&("corp.test".into(), true)), "{dns:?}");
    assert!(
        lab.net
            .exec_ok(&["ping", "-c", "1", "-W", "3", "10.10.0.1"]),
        "no traffic through the IPsec tunnel"
    );
    d.disconnect(&id).await;
    d.until_removed(&id, Duration::from_secs(15)).await;
    lab.until_state(&base, Duration::from_secs(5));
}

/// V20: an effective route outside the negotiated traffic selectors fails
/// the Tunnel; nothing is trimmed or applied.
#[tokio::test]
#[ignore = "L1: root"]
async fn routes_outside_policy() {
    let lab = fake();
    let base = lab.state();
    let mut d = Driver::new(&lab.daemon).await;
    d.put_profile("v2", &profile(&["10.10.0.0/24", "10.99.0.0/24"]))
        .await;
    let id = d.connect("v2").await;
    let t = d
        .until(&id, &creds(PASS), UP, |t| t.state == TunnelState::Failed)
        .await;
    assert_eq!(t.reason, Some(FailReason::RoutesOutsidePolicy), "{t:?}");
    assert!(!d.states(&id).contains(&TunnelState::Up));
    lab.until_state(&base, Duration::from_secs(5));
}

/// V3 (IKEv2): wrong EAP password -> `failed auth_failed`, one IKE_SA_INIT,
/// no retry, no second prompt round.
#[tokio::test]
#[ignore = "L1: root"]
async fn ikev2_no_retry_after_auth_failure() {
    let lab = fake();
    let base = lab.state();
    let mut d = Driver::new(&lab.daemon).await;
    d.put_profile("v2", &profile(&["10.10.0.0/24"])).await;
    let id = d.connect("v2").await;
    let t = d
        .until(&id, &creds("wrong-password"), UP, |t| {
            t.state == TunnelState::Failed
        })
        .await;
    assert_eq!(t.reason, Some(FailReason::AuthFailed), "{t:?}");
    d.settle(Duration::from_secs(10)).await;
    assert_eq!(ike_inits(&lab), 1, "Gateway saw a retry");
    assert_eq!(d.answered.len(), 2, "PSK + EAP once each: {:?}", d.answered);
    lab.until_state(&base, Duration::from_secs(5));
}

/// V34: charon crash -> every Tunnel it carried fails `engine_crashed`,
/// one `engine` event lists them all, routes + DNS reverted.
#[tokio::test]
#[ignore = "L1: root"]
async fn charon_crash_fails_all_its_tunnels() {
    let lab = fake();
    let base = lab.state();
    let mut d = Driver::new(&lab.daemon).await;
    d.put_profile("a", &profile(&["10.10.0.0/24"])).await;
    d.put_profile(
        "b",
        &profile_for("gw2.l1.test", &["10.11.0.0/24"], "other.test"),
    )
    .await;
    let a = d.connect("a").await;
    d.until_state(&a, &creds(PASS), UP, TunnelState::Up).await;
    let b = d.connect("b").await;
    d.until_state(&b, &creds(PASS), UP, TunnelState::Up).await;
    let charon = lab.daemon.pids_named("charon");
    assert_eq!(charon.len(), 1, "one charon for both");
    tunnelkeeper_l1::cmd::run("kill", &["-9", &charon[0].to_string()]);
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
            } => Some(tunnels.clone()),
            _ => None,
        })
        .collect();
    assert_eq!(crashes.len(), 1, "{crashes:?}");
    let mut listed = crashes[0].clone();
    listed.sort_by(|x, y| x.0.cmp(&y.0));
    let mut want = vec![a.clone(), b.clone()];
    want.sort_by(|x, y| x.0.cmp(&y.0));
    assert_eq!(listed, want);
    lab.until_state(&base, Duration::from_secs(3));
}
