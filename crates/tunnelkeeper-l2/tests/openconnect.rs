//! L2: openconnect (bundled) vs openconnect's own fake GP + Fortinet
//! servers. Auth + V36 pin only (§C.test). Root; run via ci/l2/run.sh.
#![cfg(target_os = "macos")]
#![forbid(unsafe_code)]

use std::time::Duration;

use tunnelkeeper_api::wire::{FailReason, PromptKind, TunnelState};
use tunnelkeeper_l1::drive::{Answers, Driver};
use tunnelkeeper_l2::lab::GATEWAY;
use tunnelkeeper_l2::{Lab, Openconnect};

const WITHIN: Duration = Duration::from_secs(45);

fn gp(port: u16, pin: &str) -> String {
    format!(
        "version = 1\nprotocol = \"globalprotect\"\n[globalprotect]\n\
         portal = \"https://{GATEWAY}:{port}/global-protect\"\nserver_cert_sha256 = \"{pin}\"\n"
    )
}

fn forti(pin: &str) -> String {
    format!(
        "version = 1\nprotocol = \"forti_ssl\"\n[forti_ssl]\n\
         gateway = \"https://{GATEWAY}:9443\"\nserver_cert_sha256 = \"{pin}\"\n"
    )
}

fn creds() -> Answers {
    Answers::new(&[("username", "test"), ("password", "l2-secret-Oc5gR2wE")])
}

/// openconnect processes the Daemon started so far.
fn oc_starts(lab: &Lab<Openconnect>) -> usize {
    lab.daemon
        .log()
        .matches("Engine started engine=\"openconnect\"")
        .count()
}

/// Connects, answers the login, waits until the Daemon has started the
/// tunnel-stage openconnect (= the Gateway accepted the login), disconnects.
async fn login(lab: &Lab<Openconnect>, d: &mut Driver, name: &str, toml: &str) {
    let base = lab.state();
    let before = oc_starts(lab);
    d.put_profile(name, toml).await;
    let id = d.connect(name).await;
    d.until(&id, &creds(), WITHIN, |_| oc_starts(lab) >= before + 2)
        .await;
    assert!(
        d.answered
            .iter()
            .any(|p| p.tunnel == id && p.kind == PromptKind::Password),
        "{:?}",
        d.answered
    );
    d.disconnect(&id).await;
    d.until_removed(&id, Duration::from_secs(15)).await;
    lab.until_state(&base, Duration::from_secs(10));
}

#[tokio::test]
#[ignore = "L2: root"]
async fn gp_login_reaches_tunnel_stage() {
    let lab = Lab::openconnect();
    let mut d = Driver::with_client(lab.daemon.client().await);
    let pin = lab.fake.pin_a();
    login(&lab, &mut d, "gp", &gp(8443, &pin)).await;
}

#[tokio::test]
#[ignore = "L2: root"]
async fn forti_login_reaches_tunnel_stage() {
    let lab = Lab::openconnect();
    let mut d = Driver::with_client(lab.daemon.client().await);
    let pin = lab.fake.pin_a();
    login(&lab, &mut d, "forti", &forti(&pin)).await;
}

/// V36: pin of key A accepts certs A1 and A2 (same key); key B is refused in
/// the TLS handshake, no request reaches it, and it is never retried (B27).
#[tokio::test]
#[ignore = "L2: root"]
async fn servercert_pin_spki() {
    let lab = Lab::openconnect();
    let pin = lab.fake.pin_a();
    let mut d = Driver::with_client(lab.daemon.client().await);
    login(&lab, &mut d, "a1", &gp(8443, &pin)).await;
    login(&lab, &mut d, "a2", &gp(8444, &pin)).await;

    let base = lab.state();
    let before = oc_starts(&lab);
    d.put_profile("b1", &gp(8445, &pin)).await;
    let id = d.connect("b1").await;
    let t = d
        .until(&id, &creds(), WITHIN, |t| t.state == TunnelState::Failed)
        .await;
    assert_eq!(t.reason, Some(FailReason::EngineCrashed), "{t:?}");
    d.settle(Duration::from_secs(8)).await;
    assert_eq!(oc_starts(&lab), before + 1, "retried or went past login");
    assert!(
        lab.fake.log("gp", 8443).contains("POST"),
        "positive control"
    );
    let b1 = lab.fake.log("gp", 8445);
    assert!(
        !b1.contains("POST") && !b1.contains("GET"),
        "a request reached the wrong-key Gateway:\n{b1}"
    );
    lab.until_state(&base, Duration::from_secs(10));
}

/// T38 gate (§C.engine): the openconnect the Daemon runs (the kit's
/// `Helpers/`) is the OpenSSL build with DTLS (Forti SSL) and ESP (GP).
#[test]
#[ignore = "L2: root"]
fn bundled_openconnect_is_openssl() {
    let bin = tunnelkeeper_l2::daemon::kit().join("Helpers/openconnect");
    let out = std::process::Command::new(&bin)
        .arg("--version")
        .output()
        .unwrap();
    let text = String::from_utf8_lossy(&out.stdout);
    let features = text
        .lines()
        .find(|l| l.starts_with("Using OpenSSL 3."))
        .unwrap_or_else(|| panic!("{} is not the OpenSSL 3 build:\n{text}", bin.display()));
    assert!(!text.contains("GnuTLS"), "{text}");
    for f in ["DTLS", "ESP"] {
        assert!(
            features.split([' ', ',']).any(|w| w == f),
            "feature {f} missing:\n{text}"
        );
    }
}
