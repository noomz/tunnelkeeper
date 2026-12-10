//! L1: openconnect (bundled) vs openconnect's own fake GP + Fortinet
//! servers (`ci/l1/fakes/openconnect`). Auth + V36 pin only (§C.test):
//! "logged in" = the Daemon starts the tunnel-stage openconnect after the
//! `--authenticate` one. Root; run via ci/l1/run.sh.
#![cfg(target_os = "linux")]
#![forbid(unsafe_code)]

use std::time::Duration;

use tunnelkeeper_api::wire::{FailReason, PromptKind, TunnelState};
use tunnelkeeper_l1::Lab;
use tunnelkeeper_l1::drive::{Answers, Driver};
use tunnelkeeper_l1::lab::GATEWAY;

const WITHIN: Duration = Duration::from_secs(45);

fn fake() -> Lab {
    let lab = Lab::new("openconnect", &[], &[]);
    lab.fake.wait_log("L1 fakes ready", Duration::from_secs(30));
    lab
}

/// SPKI SHA-256 of key A (certs A1 on :8443 + :9443, A2 on :8444).
fn pin_a(lab: &Lab) -> String {
    lab.fake.read("/fake/pin-a").trim().to_owned()
}

fn gp(port: u16, pin: &str) -> String {
    format!("{}server_cert_sha256 = \"{pin}\"\n", gp_unpinned(port))
}

/// No pin: openconnect checks the chain against `--cafile` (V36 off).
fn gp_unpinned(port: u16) -> String {
    format!(
        "version = 1\nprotocol = \"globalprotect\"\n[globalprotect]\n\
         portal = \"https://{GATEWAY}:{port}/global-protect\"\n"
    )
}

fn forti(pin: &str) -> String {
    format!(
        "version = 1\nprotocol = \"forti_ssl\"\n[forti_ssl]\n\
         gateway = \"https://{GATEWAY}:9443\"\nserver_cert_sha256 = \"{pin}\"\n"
    )
}

fn creds() -> Answers {
    Answers::new(&[("username", "test"), ("password", "l1-secret-Oc5gR2wE")])
}

/// openconnect processes the Daemon started so far.
fn oc_starts(lab: &Lab) -> usize {
    lab.daemon
        .log()
        .matches("Engine started engine=\"openconnect\"")
        .count()
}

/// Connects `name`, answers the login, waits until the Daemon has started
/// the tunnel-stage openconnect (= the Gateway accepted the login), then
/// disconnects and waits for a clean netns.
async fn login(lab: &Lab, d: &mut Driver, name: &str, toml: &str) {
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
    lab.until_state(&base, Duration::from_secs(5));
}

#[tokio::test]
#[ignore = "L1: root"]
async fn gp_login_reaches_tunnel_stage() {
    let lab = fake();
    let mut d = Driver::new(&lab.daemon).await;
    login(&lab, &mut d, "gp", &gp(8443, &pin_a(&lab))).await;
}

#[tokio::test]
#[ignore = "L1: root"]
async fn forti_login_reaches_tunnel_stage() {
    let lab = fake();
    let mut d = Driver::new(&lab.daemon).await;
    login(&lab, &mut d, "forti", &forti(&pin_a(&lab))).await;
}

/// V36: with the SPKI pin of key A, the Gateway with cert A1 and the one
/// with a new cert A2 (same key) are accepted; key B is refused in the TLS
/// handshake, so no request (and no credential) reaches it (no CA
/// fallback, no trust on first use), and never retried: a pin mismatch is
/// an unclassified failure (V3, B27). GP asks credentials before openconnect
/// starts (`--passwd-on-stdin`), so a prompt alone proves nothing here.
#[tokio::test]
#[ignore = "L1: root"]
async fn servercert_pin_spki() {
    let lab = fake();
    let pin = pin_a(&lab);
    let mut d = Driver::new(&lab.daemon).await;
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
    assert_eq!(d.tunnel(&id).map(|t| t.state), Some(TunnelState::Failed));
    // The fakes log every request: A1 saw the login, B1 saw nothing.
    assert!(
        lab.fake.read("/fake/gp-a1.log").contains("POST"),
        "positive control"
    );
    let b1 = lab.fake.read("/fake/gp-b1.log");
    assert!(
        !b1.contains("POST") && !b1.contains("GET"),
        "a request reached the wrong-key Gateway:\n{b1}"
    );
    lab.until_state(&base, Duration::from_secs(5));
}

/// T38 gate (§C.engine): the openconnect the Daemon runs is the OpenSSL
/// build with DTLS (Forti SSL) and ESP (GP); a GnuTLS build would pass the
/// login tests above too.
#[test]
#[ignore = "L1: root"]
fn bundled_openconnect_is_openssl() {
    let bin = tunnelkeeper_l1::stage::stage().join("libexec/tunnelkeeper/openconnect");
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

/// T38: with no pin, trust = the system CA bundle (`--cafile`; the OpenSSL
/// build loads no default store, §C.engine). Here that bundle is the fake's
/// test CA only: a self-signed Gateway (A1) is refused in the handshake, no
/// request reaches it, never retried; a CA-signed one (C1) is accepted and
/// the login reaches the tunnel stage.
#[tokio::test]
#[ignore = "L1: root"]
async fn ca_trust_without_pin() {
    let lab = Lab::with_ca("openconnect", "L1 fakes ready", "/fake/ca.crt");
    let mut d = Driver::new(&lab.daemon).await;

    let base = lab.state();
    let before = oc_starts(&lab);
    d.put_profile("a1", &gp_unpinned(8443)).await;
    let id = d.connect("a1").await;
    let t = d
        .until(&id, &creds(), WITHIN, |t| t.state == TunnelState::Failed)
        .await;
    assert_eq!(t.reason, Some(FailReason::EngineCrashed), "{t:?}");
    d.settle(Duration::from_secs(8)).await;
    assert_eq!(oc_starts(&lab), before + 1, "retried or went past login");
    let a1 = lab.fake.read("/fake/gp-a1.log");
    assert!(
        !a1.contains("POST") && !a1.contains("GET"),
        "a request reached the Gateway outside the CA:\n{a1}"
    );
    lab.until_state(&base, Duration::from_secs(5));

    login(&lab, &mut d, "c1", &gp_unpinned(8446)).await;
    assert!(
        lab.fake.read("/fake/gp-c1.log").contains("POST"),
        "positive control"
    );
}
