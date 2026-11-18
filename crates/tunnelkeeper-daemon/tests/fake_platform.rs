//! V11: the Daemon drives the OS only through `Platform`, so it runs unprivileged
//! on the in-memory fake. Extended to run the whole Daemon once it exists (T12).
#![forbid(unsafe_code)]

use tunnelkeeper_platform::fake::FakePlatform;
use tunnelkeeper_platform::{
    Address, Applied, DnsConfig, DnsScope, Platform, PlatformError, Route, RouteVia,
};

/// Full-tunnel apply set: tun, VIP, Gateway pin, default route, IPv6
/// blackhole, primary DNS. Returns what was applied, in order.
async fn bring_up_full_tunnel<P: Platform>(p: &P) -> Result<Vec<Applied>, PlatformError> {
    let mut applied = Vec::new();
    let uplink = p
        .uplink()
        .await?
        .ok_or_else(|| PlatformError::Os("no uplink".to_owned()))?;

    let tun = p.create_tun().await?;
    applied.push(Applied::Tun { name: tun.clone() });

    let vip = Address {
        iface: tun.clone(),
        addr: "10.8.0.2/24".parse().expect("valid net"),
        peer: None,
    };
    p.add_address(&vip).await?;
    applied.push(Applied::Address(vip));

    let mut routes = vec![Route::gateway_pin(
        "203.0.113.10".parse().expect("valid ip"),
        &uplink,
    )];
    for dest in ["0.0.0.0/0", "::/0"] {
        routes.push(Route {
            dest: dest.parse().expect("valid net"),
            via: RouteVia::Interface { iface: tun.clone() },
        });
    }
    for route in routes {
        p.add_route(&route).await?;
        applied.push(Applied::Route(route));
    }

    p.set_dns(&DnsConfig {
        iface: tun.clone(),
        servers: vec!["10.8.0.1".parse().expect("valid ip")],
        scope: DnsScope::Primary,
    })
    .await?;
    applied.push(Applied::Dns { iface: tun });
    Ok(applied)
}

#[tokio::test]
async fn daemon_runs_on_fake_platform() {
    let os = FakePlatform::new();
    let applied = bring_up_full_tunnel(&os).await.expect("apply on fake");

    let s = os.state();
    assert_eq!(s.tuns.len(), 1);
    assert_eq!(s.addresses.len(), 1);
    assert_eq!(s.routes.len(), 3);
    assert_eq!(s.dns.len(), 1);

    // A later Daemon process (same OS, fresh handle) reverts from plain records.
    let restarted = os.clone();
    for rec in applied.iter().rev() {
        restarted.revert(rec).await.expect("revert");
    }
    assert!(os.is_clean());
    assert!(os.state().uplink.is_some());
}

#[tokio::test]
async fn revert_survives_vanished_tun() {
    let os = FakePlatform::new();
    let applied = bring_up_full_tunnel(&os).await.expect("apply on fake");
    // Engine death took the tun (and what rode on it) down first.
    let Some(Applied::Tun { name }) = applied.first() else {
        panic!("tun first")
    };
    os.destroy_tun(name).await.expect("destroy");

    for rec in applied.iter().rev() {
        os.revert(rec).await.expect("revert is idempotent");
    }
    assert!(os.is_clean());
}
