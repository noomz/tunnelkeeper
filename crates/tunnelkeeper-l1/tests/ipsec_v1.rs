//! L1: charon (bundled) vs a libreswan IKEv1 responder: Aggressive Mode +
//! PSK + XAuth + Mode Config (`ci/l1/fakes/libreswan`), the KWI / FortiGate
//! dial-up shape (§C.test L3 fallback). Root; run via ci/l1/run.sh.
#![cfg(target_os = "linux")]
#![forbid(unsafe_code)]

use std::time::Duration;

use tunnelkeeper_api::wire::{FailReason, TunnelState};
use tunnelkeeper_l1::Lab;
use tunnelkeeper_l1::drive::{Answers, Driver};
use tunnelkeeper_l1::lab::GATEWAY;

const USER: &str = "alice";
const PASS: &str = "l1-secret-Xa1hJ5sL";
const PSK: &str = "l1-psk-Ag3fT7uM";
const UP: Duration = Duration::from_secs(45);

fn fake() -> Lab {
    let lab = Lab::new(
        "libreswan",
        &[("FAKE_USER", USER), ("FAKE_PASS", PASS), ("FAKE_PSK", PSK)],
        &[],
    );
    lab.fake
        .wait_log("L1 responder ready", Duration::from_secs(30));
    lab
}

fn profile() -> String {
    format!(
        "version = 1\nprotocol = \"ipsec\"\ngateway = \"{GATEWAY}\"\n\
         routes = [\"10.10.0.0/24\"]\ndns_domains = [\"corp.test\"]\n[ipsec]\n\
         ike = \"v1\"\nmode = \"aggressive\"\nauth = \"psk+xauth\"\n\
         ike_proposals = [\"aes256-sha256-modp2048\"]\nesp_proposals = [\"aes256-sha256\"]\n\
         remote_id = \"gw.l1.test\"\n"
    )
}

fn creds(pass: &str) -> Answers {
    Answers::new(&[("psk", PSK), ("username", USER), ("password", pass)])
}

/// Up: Mode Config address + DNS, route, traffic through ESP.
#[tokio::test]
#[ignore = "L1: root"]
async fn ikev1_aggressive_xauth_up() {
    let lab = fake();
    let base = lab.state();
    let mut d = Driver::new(&lab.daemon).await;
    d.put_profile("v1", &profile()).await;
    let id = d.connect("v1").await;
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
        addrs.contains("inet 10.30.0."),
        "Mode Config address: {addrs}"
    );
    let dns = lab.daemon.link_dns(&lab.net, tun);
    assert_eq!(dns.servers, ["10.30.0.53"], "{dns:?}");
    assert!(
        lab.net
            .exec_ok(&["ping", "-c", "1", "-W", "3", "10.10.0.1"]),
        "no traffic through the IPsec tunnel"
    );
    d.disconnect(&id).await;
    d.until_removed(&id, Duration::from_secs(15)).await;
    lab.until_state(&base, Duration::from_secs(5));
}

/// V3 (IKEv1, B13): wrong XAuth password -> `failed auth_failed` (charon
/// raises no alert here; the adapter reads the XAuth rejection), one
/// Aggressive Mode exchange, no retry.
#[tokio::test]
#[ignore = "L1: root"]
async fn ikev1_no_retry_after_xauth_failure() {
    let lab = fake();
    let base = lab.state();
    let mut d = Driver::new(&lab.daemon).await;
    d.put_profile("v1", &profile()).await;
    let id = d.connect("v1").await;
    let t = d
        .until(&id, &creds("wrong-password"), UP, |t| {
            t.state == TunnelState::Failed
        })
        .await;
    assert_eq!(t.reason, Some(FailReason::AuthFailed), "{t:?}");
    d.settle(Duration::from_secs(10)).await;
    let logs = lab.fake.logs();
    let exchanges = logs.matches("responding to Aggressive Mode").count();
    assert_eq!(exchanges, 1, "Gateway saw a retry:\n{logs}");
    assert_eq!(
        d.answered.len(),
        2,
        "PSK + XAuth once each: {:?}",
        d.answered
    );
    lab.until_state(&base, Duration::from_secs(5));
}
