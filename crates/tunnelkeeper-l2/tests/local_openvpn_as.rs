//! L2 (local macOS 27 only, T44): openvpn2 (bundled) vs the L1 OpenVPN
//! Access Server container on the LAN Gateway host. ci/l2/local.sh sets the
//! server up and leaves its user-login profile at `TK_L2_AS_OVPN`; it goes
//! through the real `tunnelkeeper profile import`. Root; ci/l2/run.sh skips
//! this file without `TK_L2_REMOTE`.
#![cfg(target_os = "macos")]
#![forbid(unsafe_code)]

use std::process::Command;
use std::time::Duration;

use tunnelkeeper_api::wire::TunnelState;
use tunnelkeeper_l1::drive::{Answers, Driver};
use tunnelkeeper_l2::Lab;
use tunnelkeeper_l2::daemon::kit;

const USER: &str = "alice";
const PASS: &str = "l2-secret-As9kPq2v";

#[tokio::test]
#[ignore = "L2: root, local"]
async fn openvpn_as_up() {
    let (lab, _) = Lab::remote();
    let base = lab.state();
    let file = std::env::var("TK_L2_AS_OVPN").expect("TK_L2_AS_OVPN unset: ci/l2/local.sh");
    let ovpn = std::fs::read_to_string(&file).unwrap();
    // V15: the TOML keeps neither the user-locked markers nor the key.
    let block = |name: &str| -> String {
        let open = format!("<{name}>\n");
        let start = ovpn.find(&open).unwrap_or_else(|| panic!("no <{name}>")) + open.len();
        let end = start + ovpn[start..].find(&format!("</{name}>")).unwrap();
        ovpn[start..end].to_owned()
    };
    let (cert, key) = (block("cert"), block("key"));
    let import = Command::new(kit().join("MacOS/tunnelkeeper"))
        .args(["profile", "import", &file, "--name", "as", "--print"])
        .output()
        .unwrap();
    assert!(
        import.status.success(),
        "import of the AS profile failed:\n{}",
        String::from_utf8_lossy(&import.stderr)
    );
    let toml = String::from_utf8(import.stdout).unwrap();
    assert!(!toml.contains("OVPN_ACCESS_SERVER_USERNAME"), "{toml}");
    assert!(!toml.contains("PRIVATE KEY"), "{toml}");
    let mut d = Driver::with_client(lab.daemon.client().await);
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
    d.disconnect(&id).await;
    d.until_removed(&id, Duration::from_secs(15)).await;
    lab.until_state(&base, Duration::from_secs(10));
}
