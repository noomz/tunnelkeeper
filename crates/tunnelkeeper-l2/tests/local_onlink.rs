//! L2 (local macOS 27 only, T72): V52 with the Gateway host on the guest's
//! own LAN: a bridged Tart guest (ci/l2/local.sh --bridged, which sets
//! `TK_L2_ONLINK`). The kernel then keeps a scoped ARP entry for the
//! Gateway beside the Daemon's pin (B58). Root; ci/l2/run.sh skips this file
//! without `TK_L2_ONLINK`.
#![cfg(target_os = "macos")]
#![forbid(unsafe_code)]

use std::path::Path;
use std::time::Duration;

use tunnelkeeper_api::wire::TunnelState;
use tunnelkeeper_l1::cmd::run;
use tunnelkeeper_l1::drive::Driver;
use tunnelkeeper_l1::journal;
use tunnelkeeper_l2::Lab;
use tunnelkeeper_l2::daemon::STATE;
use tunnelkeeper_l2::ikev2::{creds, pinned, profile};

const UP: Duration = Duration::from_secs(45);

/// The kernel's ARP entry for `gw` (flag L): `gw` is on the uplink subnet.
/// host::state drops these as noise, so read the table here.
fn arp_entry(gw: &str) -> bool {
    run("netstat", &["-rn", "-f", "inet"]).lines().any(|l| {
        let f: Vec<&str> = l.split_whitespace().collect();
        f.len() >= 3 && f[0] == gw && f[2].contains('L')
    })
}

/// V52 (B58): each disconnect removes the pin although an ARP entry for
/// the Gateway sits beside it; B58 left it on every one, so three rounds.
#[tokio::test]
#[ignore = "L2: root, local"]
async fn gateway_pin_onlink_reverted() {
    let (lab, gw) = Lab::remote();
    let base = lab.state();
    assert!(!pinned(&base, &gw), "pin before the test: {base:?}");
    let mut d = Driver::with_client(lab.daemon.client().await);
    d.put_profile(
        "v2",
        &profile(&gw, "gw.l1.test", &["10.10.0.0/24"], "corp.test"),
    )
    .await;
    for round in 1..=3 {
        let id = d.connect("v2").await;
        d.until_state(&id, &creds(), UP, TunnelState::Up).await;
        assert!(
            pinned(&lab.state(), &gw),
            "round {round}: no Gateway pin while up"
        );
        assert!(
            arp_entry(&gw),
            "round {round}: no ARP entry for {gw}: Gateway not on the guest's LAN \
             (ci/l2/local.sh --bridged), the test proves nothing"
        );
        d.disconnect(&id).await;
        d.until_removed(&id, Duration::from_secs(15)).await;
        lab.until_state(&base, Duration::from_secs(10));
        assert!(
            journal::live(Path::new(STATE)).is_empty(),
            "round {round}: journal not empty"
        );
    }
}
