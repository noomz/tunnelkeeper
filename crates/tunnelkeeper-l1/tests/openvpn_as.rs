//! L1: openvpn2 (bundled) vs OpenVPN Access Server (`ci/l1/fakes/openvpn-as`).
//! The Profile is the server's own user-login profile through the real
//! `tunnelkeeper profile import` (I.import). Root; run via ci/l1/run.sh.
#![cfg(target_os = "linux")]
#![forbid(unsafe_code)]

use std::time::Duration;

use tunnelkeeper_api::wire::TunnelState;
use tunnelkeeper_l1::Lab;
use tunnelkeeper_l1::cmd::eventually;
use tunnelkeeper_l1::drive::{Answers, Driver};
use tunnelkeeper_l1::lab::GATEWAY;

const USER: &str = "alice";
const PASS: &str = "l1-secret-As9kPq2v";
const SACLI: &str = "/usr/local/openvpn_as/scripts/sacli";

fn sacli(lab: &Lab, args: &str) -> String {
    lab.fake.sh(&format!("{SACLI} {args}"))
}

#[tokio::test]
#[ignore = "L1: root"]
async fn openvpn_as_up() {
    let lab = Lab::new("openvpn-as", &[], &[]);
    let base = lab.state();
    eventually("Access Server up", Duration::from_secs(240), || {
        lab.fake.sh_ok(&format!(
            "{SACLI} status 2>/dev/null | grep -q '\"openvpn_0\": \"on\"'"
        ))
    });
    sacli(
        &lab,
        &format!("--key host.name --value {GATEWAY} ConfigPut"),
    );
    sacli(
        &lab,
        &format!("--user {USER} --key type --value user_connect UserPropPut"),
    );
    sacli(
        &lab,
        &format!("--user {USER} --new_pass {PASS} SetLocalPassword"),
    );
    sacli(&lab, "start");
    eventually("Access Server restarted", Duration::from_secs(120), || {
        lab.fake.sh_ok(&format!(
            "{SACLI} status 2>/dev/null | grep -q '\"openvpn_0\": \"on\"'"
        ))
    });
    let mut ovpn = String::new();
    eventually("user-login profile", Duration::from_secs(60), || {
        let o = tunnelkeeper_l1::cmd::output(
            "docker",
            &[
                "exec",
                &lab.fake.name,
                SACLI,
                "--user",
                USER,
                "GetUserlogin",
            ],
        );
        ovpn = String::from_utf8_lossy(&o.stdout).into_owned();
        o.status.success() && ovpn.contains("<ca>")
    });
    // V15: the TOML keeps neither the user-locked markers nor the key.
    let block = |name: &str| -> String {
        let open = format!("<{name}>\n");
        let start = ovpn.find(&open).unwrap_or_else(|| panic!("no <{name}>")) + open.len();
        let end = start + ovpn[start..].find(&format!("</{name}>")).unwrap();
        ovpn[start..end].to_owned()
    };
    let (cert, key) = (block("cert"), block("key"));
    let file = lab.daemon.dir.join("tmp/as.ovpn");
    std::fs::write(&file, &ovpn).unwrap();
    let import = std::process::Command::new(tunnelkeeper_l1::stage::exe())
        .args(["profile", "import"])
        .arg(&file)
        .args(["--name", "as", "--print"])
        .output()
        .unwrap();
    assert!(
        import.status.success(),
        "import of the AS profile failed:\n{}\n--- profile ---\n{ovpn}",
        String::from_utf8_lossy(&import.stderr)
    );
    let toml = String::from_utf8(import.stdout).unwrap();
    assert!(!toml.contains("OVPN_ACCESS_SERVER_USERNAME"), "{toml}");
    assert!(!toml.contains("PRIVATE KEY"), "{toml}");
    let mut d = Driver::new(&lab.daemon).await;
    d.put_profile("as", &toml).await;
    let id = d.connect("as").await;
    let creds = Answers::new(&[
        ("username", USER),
        ("password", PASS),
        ("cert", cert.as_str()),
        ("key", key.as_str()),
    ]);
    d.until_state(&id, &creds, Duration::from_secs(60), TunnelState::Up)
        .await;
    let tuns = lab.net.tuns();
    assert_eq!(tuns.len(), 1, "{tuns:?}");
    d.disconnect(&id).await;
    d.until_removed(&id, Duration::from_secs(15)).await;
    lab.until_state(&base, Duration::from_secs(5));
}
