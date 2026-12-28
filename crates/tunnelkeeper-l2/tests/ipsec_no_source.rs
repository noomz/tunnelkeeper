//! L2: charon (bundled) started while the host has no source address towards
//! the Gateway, as on wake before the network is back. No IKE responder: a new
//! attempt that gets as far as sending, once the route is back, is the result.
//! Root; run via ci/l2/run.sh.
#![cfg(target_os = "macos")]
#![forbid(unsafe_code)]

use std::time::Duration;

use tunnelkeeper_api::wire::{FailReason, TunnelState};
use tunnelkeeper_l1::cmd::{eventually, output, quiet, run};
use tunnelkeeper_l1::drive::{Answers, Driver};
use tunnelkeeper_l2::Lab;

/// TEST-NET-2: only the default route covers it, nothing answers.
const GATEWAY: &str = "198.51.100.7";

/// The host without its default route. `restore` checks that it is back; drop
/// covers a panic, ci/l2/run.sh a killed test process.
struct NoDefaultRoute {
    router: String,
}

fn default_router() -> Option<String> {
    let out = output("route", &["-n", "get", "default"]);
    String::from_utf8_lossy(&out.stdout)
        .lines()
        .find_map(|l| l.trim().strip_prefix("gateway: ").map(str::to_owned))
}

impl NoDefaultRoute {
    fn new() -> Self {
        let router = default_router().expect("default route through a router");
        run("route", &["-n", "delete", "default"]);
        Self { router }
    }

    fn restore(self) {
        run("route", &["-n", "add", "default", &self.router]);
        assert_eq!(default_router().as_ref(), Some(&self.router));
    }
}

impl Drop for NoDefaultRoute {
    fn drop(&mut self) {
        if default_router().is_none() {
            quiet("route", &["-n", "add", "default", &self.router]);
        }
    }
}

/// IKEv1 Aggressive without `local_id` identifies itself by its source
/// address. None yet = transport failure: retried once the network is back,
/// with the answers given before (V4), never `engine_crashed`.
#[tokio::test]
#[ignore = "L2: root"]
async fn ipsec_without_source_address_retries() {
    let lab = Lab::daemon_only();
    let mut d = Driver::with_client(lab.daemon.client().await);
    let profile = format!(
        "version = 1\nprotocol = \"ipsec\"\ngateway = \"{GATEWAY}\"\n\
         routes = [\"10.10.0.0/24\"]\n[ipsec]\nike = \"v1\"\nmode = \"aggressive\"\n\
         auth = \"psk+xauth\"\nike_proposals = [\"aes256-sha256-modp2048\"]\n\
         esp_proposals = [\"aes256-sha256\"]\n"
    );
    d.put_profile("ike", &profile).await;
    let creds = Answers::new(&[
        ("psk", "l2-psk-Rt5yHb2c"),
        ("username", "alice"),
        ("password", "l2-secret-Kp4sWn8e"),
    ]);

    let offline = NoDefaultRoute::new();
    let id = d.connect("ike").await;
    let t = d
        .until(&id, &creds, Duration::from_secs(20), |t| {
            matches!(t.state, TunnelState::Failed | TunnelState::Reconnecting)
        })
        .await;
    assert_ne!(t.reason, Some(FailReason::EngineCrashed), "{t:?}");
    assert_eq!(t.state, TunnelState::Reconnecting, "{t:?}");

    // Engine output reaches the log on its own task, maybe after the state.
    eventually("charon's no-source line", Duration::from_secs(5), || {
        lab.daemon.log().contains("no source address to reach")
    });
    let before = lab.daemon.log();
    assert!(!before.contains("sending packet: from"), "{before}");

    offline.restore();
    let sent = format!("to {GATEWAY}[500]");
    for _ in 0..30 {
        d.settle(Duration::from_secs(1)).await;
        if lab.daemon.log()[before.len()..]
            .lines()
            .any(|l| l.contains("sending packet: from") && l.contains(&sent))
        {
            return;
        }
    }
    panic!(
        "no new IKE attempt after the network came back: {:?}",
        d.tunnel(&id)
    );
}
