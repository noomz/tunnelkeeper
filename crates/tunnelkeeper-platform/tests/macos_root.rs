//! L2 (root): the real macOS Platform applies and reverts (§C.arch T18).
//! Changes the host's routes and DNS for a few seconds, so it is ignored by
//! default. Run as root:
//!
//!     cargo test -p tunnelkeeper-platform --test macos_root --no-run
//!     sudo target/debug/deps/macos_root-<hash> --ignored --test-threads=1
#![cfg(target_os = "macos")]
#![forbid(unsafe_code)]

use std::io::Write;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use tunnelkeeper_platform::{
    Address, DnsConfig, DnsScope, MacOs, Platform, PlatformError, Route, RouteVia, open_utun,
};

const PIN_HOST: &str = "192.0.2.77";
const SPLIT_DOMAIN: &str = "tk-test.invalid";
const SPLIT_DNS: &str = "198.18.77.53";
const FULL_DNS: &str = "198.18.77.54";

fn out(cmd: &str, args: &[&str]) -> String {
    let o = Command::new(cmd).args(args).output().expect(cmd);
    String::from_utf8_lossy(&o.stdout).into_owned()
}

fn scutil(script: &str) -> String {
    let mut child = Command::new("scutil")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .expect("scutil");
    child
        .stdin
        .take()
        .expect("stdin")
        .write_all(script.as_bytes())
        .expect("write");
    String::from_utf8_lossy(&child.wait_with_output().expect("scutil").stdout).into_owned()
}

/// `interface:` of `route -n get`.
fn route_iface(dest: &str) -> Option<String> {
    let mut args = vec!["-n", "get"];
    if dest.contains(':') {
        args.push("-inet6");
    }
    args.push(dest);
    out("route", &args)
        .lines()
        .find_map(|l| l.trim().strip_prefix("interface: ").map(str::to_owned))
}

fn primary_iface() -> Option<String> {
    scutil("show State:/Network/Global/IPv4\n")
        .lines()
        .find_map(|l| {
            l.trim()
                .strip_prefix("PrimaryInterface : ")
                .map(str::to_owned)
        })
}

/// The default resolver of `scutil --dns`: first block of the main section
/// with no `domain` and not `Supplemental` (Tailscale and the like list
/// supplemental resolvers ahead of it).
fn default_resolver() -> String {
    let dns = out("scutil", &["--dns"]);
    let main = dns
        .split("DNS configuration (for scoped queries)")
        .next()
        .unwrap_or("");
    main.split("resolver #")
        .skip(1)
        .find(|block| {
            !block.lines().any(|l| l.trim_start().starts_with("domain"))
                && !block.contains("Supplemental")
        })
        .unwrap_or("")
        .to_owned()
}

fn eventually(what: &str, f: impl Fn() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(5);
    while !f() {
        assert!(Instant::now() < deadline, "timed out: {what}");
        std::thread::sleep(Duration::from_millis(100));
    }
}

/// Undoes what a failed assertion would leave: DNS keys and the pin (the
/// utun routes die with the utun fd).
struct Cleanup(String);

impl Drop for Cleanup {
    fn drop(&mut self) {
        let base = format!("State:/Network/Service/tunnelkeeper-{}", self.0);
        scutil(&format!(
            "remove {base}/DNS\nremove {base}/IPv4\nremove {base}/IPv6\n"
        ));
        let _ = Command::new("route")
            .args(["-n", "delete", "-host", PIN_HOST])
            .output();
    }
}

#[tokio::test]
#[ignore = "root: changes the host's routes and DNS"]
async fn macos_platform_apply_revert() {
    assert_eq!(out("id", &["-u"]).trim(), "0", "run as root");
    let os = MacOs::new();
    let changes = os.network_changes();
    let generation = *changes.borrow();
    let uplink = os.uplink().await.expect("uplink").expect("a network is up");

    // D1: two picks never share a unit; the Engine opens the picked one.
    let a = os.create_tun().await.expect("create a");
    let b = os.create_tun().await.expect("create b");
    assert_ne!(a, b, "reserved names are skipped");
    os.destroy_tun(&b).await.expect("release b");
    let engine_fd = open_utun(&a).expect("Engine opens the picked unit");
    let _cleanup = Cleanup(a.clone());
    let ifaces = os.interfaces().await.expect("interfaces");
    assert!(
        ifaces.iter().any(|i| i.name == a && i.tunnel),
        "{a} listed as ours"
    );

    // D3: address, duplicate refused.
    let addr = Address {
        iface: a.clone(),
        addr: "198.18.77.2/32".parse().unwrap(),
        peer: None,
    };
    os.add_address(&addr).await.expect("address");
    assert!(matches!(
        os.add_address(&addr).await,
        Err(PlatformError::AlreadyExists(_))
    ));
    let into = |dest: &str| Route {
        dest: dest.parse().unwrap(),
        via: RouteVia::Interface { iface: a.clone() },
    };

    // D2: net route into the utun, duplicate refused.
    let net = into("198.18.78.0/24");
    os.add_route(&net).await.expect("net route");
    assert_eq!(route_iface("198.18.78.9").as_deref(), Some(a.as_str()));
    assert!(matches!(
        os.add_route(&net).await,
        Err(PlatformError::AlreadyExists(_))
    ));

    // Pin through the uplink, then the Full tunnel's /0 as two halves.
    let pin = Route::gateway_pin(PIN_HOST.parse().unwrap(), &uplink);
    os.add_route(&pin).await.expect("pin");
    let full = into("0.0.0.0/0");
    os.add_route(&full).await.expect("full");
    assert_eq!(
        route_iface("203.0.113.5").as_deref(),
        Some(a.as_str()),
        "/1 halves win"
    );
    assert_eq!(
        route_iface(PIN_HOST),
        Some(uplink.iface.clone()),
        "pin bypasses the tunnel"
    );
    assert_eq!(
        os.uplink().await.unwrap(),
        Some(uplink.clone()),
        "configd's default untouched"
    );

    // V21 needs ::/0 into an IPv4-only utun (IPv6 blackhole).
    let v6 = into("::/0");
    os.add_route(&v6).await.expect("::/0 into IPv4-only utun");
    assert_eq!(route_iface("2001:db8::1").as_deref(), Some(a.as_str()));
    // No Engine behind the utun: give the host its network back at once.
    os.remove_route(&v6).await.expect("remove ::/0");
    os.remove_route(&full).await.expect("remove /0");
    assert_eq!(
        route_iface("203.0.113.5"),
        Some(uplink.iface.clone()),
        "default back to uplink"
    );

    // D4 Split: match-domain resolver, primary service unchanged.
    let primary = primary_iface();
    os.set_dns(&DnsConfig {
        iface: a.clone(),
        servers: vec![SPLIT_DNS.parse().unwrap()],
        scope: DnsScope::Match {
            domains: vec![SPLIT_DOMAIN.into()],
        },
    })
    .await
    .expect("split dns");
    eventually("split resolver listed", || {
        let dns = out("scutil", &["--dns"]);
        dns.contains(SPLIT_DOMAIN) && dns.contains(SPLIT_DNS)
    });
    assert_eq!(
        primary_iface(),
        primary,
        "Split never takes the primary service"
    );
    assert!(
        !default_resolver().contains(SPLIT_DNS),
        "Split is not the default resolver"
    );

    // D4 Full: OverridePrimary makes it the default resolver.
    os.set_dns(&DnsConfig {
        iface: a.clone(),
        servers: vec![FULL_DNS.parse().unwrap()],
        scope: DnsScope::Primary,
    })
    .await
    .expect("full dns");
    eventually("full resolver is the default", || {
        default_resolver().contains(FULL_DNS)
    });
    eventually("split domain gone", || {
        !out("scutil", &["--dns"]).contains(SPLIT_DOMAIN)
    });

    os.clear_dns(&a).await.expect("clear dns");
    eventually("dns cleared", || {
        !out("scutil", &["--dns"]).contains(FULL_DNS)
    });
    os.clear_dns(&a).await.expect("clear twice");
    eventually("primary restored", || primary_iface() == primary);

    // D6: none of our own changes counted as a network change.
    std::thread::sleep(Duration::from_secs(1));
    assert_eq!(
        *changes.borrow(),
        generation,
        "own utun changes are not network changes"
    );

    // Revert, each twice (V1: idempotent).
    for _ in 0..2 {
        os.remove_route(&v6).await.expect("remove ::/0");
        os.remove_route(&full).await.expect("remove /0");
        os.remove_route(&pin).await.expect("remove pin");
        os.remove_route(&net).await.expect("remove net");
        os.remove_address(&addr).await.expect("remove address");
    }
    assert_eq!(
        route_iface("203.0.113.5"),
        Some(uplink.iface.clone()),
        "default back to uplink"
    );
    assert_ne!(route_iface("198.18.78.9").as_deref(), Some(a.as_str()));
    assert!(
        !out("netstat", &["-rn", "-f", "inet"]).contains(PIN_HOST),
        "pin gone"
    );

    // Engine gone: its utun takes its routes along; reverting them is Ok.
    os.add_address(&addr).await.expect("address again");
    os.add_route(&net).await.expect("net again");
    drop(engine_fd);
    eventually("utun gone with the Engine fd", || {
        !out("ifconfig", &["-l"]).split_whitespace().any(|n| n == a)
    });
    os.remove_route(&net)
        .await
        .expect("route on vanished utun: Ok");
    os.remove_address(&addr)
        .await
        .expect("address on vanished utun: Ok");
    os.destroy_tun(&a).await.expect("release a");
}

/// B28: a Gateway that is the uplink's own router. XNU refuses a route to a
/// host via itself; the connected route already covers it, so no pin.
#[tokio::test]
#[ignore = "root: changes the host's routes"]
async fn macos_pin_skipped_for_own_router() {
    assert_eq!(out("id", &["-u"]).trim(), "0", "run as root");
    let os = MacOs::new();
    let uplink = os.uplink().await.expect("uplink").expect("a network is up");
    let router = uplink.gateway.to_string();
    let before = route_iface(&router);
    let pin = Route::gateway_pin(uplink.gateway, &uplink);
    let added = os.add_route(&pin).await;
    assert!(
        matches!(added, Err(PlatformError::AlreadyExists(_))),
        "pin to the router itself: {added:?}"
    );
    assert_eq!(route_iface(&router), before, "router's route untouched");
}

/// T29 Gate A: a Gateway on a local address (lo0 alias). Its host route
/// already exists, so the pin is refused (`AlreadyExists`) and traffic to it
/// stays on lo0 instead of leaving through the uplink router.
#[tokio::test]
#[ignore = "root: changes the host's addresses"]
async fn macos_pin_skipped_for_local_gateway() {
    const GATEWAY: &str = "10.231.0.1";
    struct Alias;
    impl Drop for Alias {
        fn drop(&mut self) {
            let _ = Command::new("ifconfig")
                .args(["lo0", "-alias", GATEWAY])
                .output();
        }
    }
    assert_eq!(out("id", &["-u"]).trim(), "0", "run as root");
    let os = MacOs::new();
    let uplink = os.uplink().await.expect("uplink").expect("a network is up");
    let o = Command::new("ifconfig")
        .args(["lo0", "alias", GATEWAY, "255.255.255.255"])
        .output()
        .expect("ifconfig");
    assert!(o.status.success(), "{o:?}");
    let _alias = Alias;
    assert_eq!(route_iface(GATEWAY).as_deref(), Some("lo0"));
    let pin = Route::gateway_pin(GATEWAY.parse().unwrap(), &uplink);
    let added = os.add_route(&pin).await;
    if added.is_ok() {
        os.remove_route(&pin).await.expect("remove pin");
    }
    assert!(
        matches!(added, Err(PlatformError::AlreadyExists(_))),
        "pin to a local address: {added:?}"
    );
    assert_eq!(route_iface(GATEWAY).as_deref(), Some("lo0"));
}
