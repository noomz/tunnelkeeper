//! L1 (netns): the real Linux Platform applies and reverts tun, addresses,
//! routes, pin, uplink and the network watch (§C.arch T19) inside a
//! private network namespace. No root needed; DNS is covered by
//! `linux_root.rs` (resolved lives in the host namespace).
//!
//!     cargo test -p tunnelkeeper-platform --test linux_netns --no-run
//!     unshare -rn target/debug/deps/linux_netns-<hash> --ignored --test-threads=1
#![cfg(target_os = "linux")]
#![forbid(unsafe_code)]

use std::process::Command;
use std::time::{Duration, Instant};

use tunnelkeeper_platform::{Address, Linux, Platform, PlatformError, Route, RouteVia, Uplink};

const PIN_HOST: &str = "192.0.2.77";

fn ip(args: &[&str]) -> String {
    let o = Command::new("ip").args(args).output().expect("ip");
    assert!(
        o.status.success(),
        "ip {args:?}: {}",
        String::from_utf8_lossy(&o.stderr)
    );
    String::from_utf8_lossy(&o.stdout).into_owned()
}

/// `dev` of `ip route get`.
fn route_dev(dest: &str) -> Option<String> {
    let fam = if dest.contains(':') { "-6" } else { "-4" };
    let o = Command::new("ip")
        .args([fam, "route", "get", dest])
        .output()
        .expect("ip");
    let out = String::from_utf8_lossy(&o.stdout).into_owned();
    let mut words = out.split_whitespace();
    words.find(|w| *w == "dev")?;
    words.next().map(str::to_owned)
}

fn link_exists(name: &str) -> bool {
    Command::new("ip")
        .args(["link", "show", "dev", name])
        .output()
        .expect("ip")
        .status
        .success()
}

fn eventually(what: &str, f: impl Fn() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(5);
    while !f() {
        assert!(Instant::now() < deadline, "timed out: {what}");
        std::thread::sleep(Duration::from_millis(100));
    }
}

#[tokio::test]
#[ignore = "netns: run under unshare -rn"]
async fn linux_platform_apply_revert() {
    let links = ip(&["-o", "link", "show"]);
    assert!(
        links.lines().all(|l| l.contains(": lo:")),
        "not an empty network namespace; run under unshare -rn:\n{links}"
    );
    ip(&["link", "set", "lo", "up"]);
    // B9: new links (our tuns) start with IPv6 off.
    std::fs::write("/proc/sys/net/ipv6/conf/default/disable_ipv6", "1").unwrap();
    // A physical-looking uplink: dummy with a router.
    ip(&["link", "add", "up0", "type", "dummy"]);
    ip(&["addr", "add", "10.99.0.2/24", "dev", "up0"]);
    ip(&["link", "set", "up0", "up"]);
    ip(&["route", "add", "default", "via", "10.99.0.1", "dev", "up0"]);

    let state = std::env::temp_dir().join(format!("tk-netns-{}", std::process::id()));
    std::fs::create_dir_all(&state).unwrap();
    let os = Linux::new(&state);
    let uplink = os
        .uplink()
        .await
        .expect("uplink")
        .expect("up0 is the uplink");
    assert_eq!(
        uplink,
        Uplink {
            iface: "up0".into(),
            gateway: "10.99.0.1".parse().unwrap()
        }
    );
    let changes = os.network_changes();
    // Let the watch take its first look before we change anything.
    std::thread::sleep(Duration::from_millis(500));
    let generation = *changes.borrow();

    // tun: kernel-named tkN, persistent, ours.
    let a = os.create_tun().await.expect("create a");
    let b = os.create_tun().await.expect("create b");
    assert!(
        a.starts_with("tk") && b.starts_with("tk") && a != b,
        "{a} {b}"
    );
    assert!(link_exists(&a), "persistent without an fd");
    let ifaces = os.interfaces().await.unwrap();
    assert!(ifaces.iter().any(|i| i.name == a && i.tunnel));
    assert!(ifaces.iter().any(|i| i.name == "up0" && !i.tunnel));

    // Address with peer; duplicate refused; link brought up.
    let addr = Address {
        iface: a.clone(),
        addr: "198.18.77.2/32".parse().unwrap(),
        peer: Some("198.18.77.1".parse().unwrap()),
    };
    os.add_address(&addr).await.expect("address");
    assert!(matches!(
        os.add_address(&addr).await,
        Err(PlatformError::AlreadyExists(_))
    ));
    assert!(ip(&["-o", "addr", "show", "dev", &a]).contains("198.18.77.2 peer 198.18.77.1"));

    let into = |dest: &str| Route {
        dest: dest.parse().unwrap(),
        via: RouteVia::Interface { iface: a.clone() },
    };
    let net = into("198.18.78.0/24");
    os.add_route(&net).await.expect("net route");
    assert_eq!(route_dev("198.18.78.9").as_deref(), Some(a.as_str()));
    assert!(matches!(
        os.add_route(&net).await,
        Err(PlatformError::AlreadyExists(_))
    ));

    // Route into a tun that is still down: add_route raises it first.
    let into_b = Route {
        dest: "198.18.80.0/24".parse().unwrap(),
        via: RouteVia::Interface { iface: b.clone() },
    };
    os.add_route(&into_b).await.expect("route into a down tun");

    // Pin via the uplink, then Full /0 as halves; the system default stays.
    let pin = Route::gateway_pin(PIN_HOST.parse().unwrap(), &uplink);
    os.add_route(&pin).await.expect("pin");
    let full = into("0.0.0.0/0");
    os.add_route(&full).await.expect("full");
    assert_eq!(
        route_dev("203.0.113.5").as_deref(),
        Some(a.as_str()),
        "/1 halves win"
    );
    assert_eq!(
        route_dev(PIN_HOST).as_deref(),
        Some("up0"),
        "pin bypasses the tunnel"
    );
    assert_eq!(
        os.uplink().await.unwrap(),
        Some(uplink.clone()),
        "default untouched"
    );

    // V21: ::/0 into an IPv4-only tun, even with IPv6 off by default (B9).
    let ipv6_off = format!("/proc/sys/net/ipv6/conf/{a}/disable_ipv6");
    assert_eq!(std::fs::read_to_string(&ipv6_off).unwrap().trim(), "1");
    let v6 = into("::/0");
    os.add_route(&v6).await.expect("::/0 into IPv4-only tun");
    assert_eq!(std::fs::read_to_string(&ipv6_off).unwrap().trim(), "0");
    assert_eq!(route_dev("2001:db8::1").as_deref(), Some(a.as_str()));

    // Someone else's identical route: add refused, our remove leaves it.
    ip(&["route", "add", "198.18.79.0/24", "dev", "up0"]);
    let theirs = Route {
        dest: "198.18.79.0/24".parse().unwrap(),
        via: RouteVia::Interface {
            iface: "up0".into(),
        },
    };
    assert!(matches!(
        os.add_route(&theirs).await,
        Err(PlatformError::AlreadyExists(_))
    ));
    os.remove_route(&theirs).await.expect("remove not ours: Ok");
    assert_eq!(
        route_dev("198.18.79.9").as_deref(),
        Some("up0"),
        "foreign route kept"
    );

    // None of our own changes is a network change.
    std::thread::sleep(Duration::from_secs(1));
    assert_eq!(
        *changes.borrow(),
        generation,
        "own tun changes are not network changes"
    );

    // Revert, each twice (V1: idempotent).
    for _ in 0..2 {
        os.remove_route(&v6).await.expect("remove ::/0");
        os.remove_route(&full).await.expect("remove /0");
        os.remove_route(&pin).await.expect("remove pin");
        os.remove_route(&net).await.expect("remove net");
        os.remove_address(&addr).await.expect("remove address");
    }
    assert_eq!(route_dev("203.0.113.5").as_deref(), Some("up0"));
    assert_ne!(route_dev("198.18.78.9").as_deref(), Some(a.as_str()));
    assert!(!ip(&["route", "show"]).contains(PIN_HOST), "pin gone");
    assert!(!ip(&["-o", "addr", "show", "dev", &a]).contains("198.18.77.2"));

    // Destroy takes the link and its routes; reverts after that are Ok.
    os.add_route(&net).await.expect("net again");
    os.destroy_tun(&a).await.expect("destroy a");
    assert!(!link_exists(&a));
    os.destroy_tun(&a).await.expect("destroy twice");
    os.remove_route(&net).await.expect("route on gone tun: Ok");
    os.remove_address(&addr)
        .await
        .expect("address on gone tun: Ok");
    os.clear_dns(&a).await.expect("dns of gone tun: Ok");
    os.destroy_tun(&b).await.expect("destroy b");
    assert!(!os.interfaces().await.unwrap().iter().any(|i| i.tunnel));

    // A real network change: the uplink's router moves.
    ip(&[
        "route",
        "replace",
        "default",
        "via",
        "10.99.0.254",
        "dev",
        "up0",
    ]);
    eventually("network change seen", || *changes.borrow() != generation);
    assert_eq!(
        os.uplink().await.unwrap().map(|u| u.gateway),
        Some("10.99.0.254".parse().unwrap())
    );
    let _ = std::fs::remove_dir_all(&state);
}
