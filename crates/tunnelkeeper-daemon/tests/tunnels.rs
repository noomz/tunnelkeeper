//! T12: Tunnel state machine, failure classification, backoff, admission.
//! L0 on the in-memory Platform fake and a scripted fake Engine (V11).
//! Tests named per §V: V3 `no_retry_after_auth_failure`, V4
//! `reconnect_only_on_transport_failure`, V18 `admission_rules`, V19
//! `up_after_apply`, V23 `reconnect_holds_routes` (L0 half), V34
//! `engine_crash_cleanup` (L0 half). V31 lives in `prompts.rs`. T20: V21
//! `ipv6_blackhole` (L0 half; L1 → T28), V22 `split_dns_unused`. T23: V20
//! `routes_outside_policy` (L0 half), `ipsec_engine_busy`, `daemon_holds_ipsec_tun`.
#![forbid(unsafe_code)]

mod common;

use common::*;

use std::net::IpAddr;
use std::time::Duration;

use ipnet::IpNet;
use tunnelkeeper_api::error::ErrorCode;
use tunnelkeeper_api::wire::{Engine, EngineState, Event, FailReason, TunnelState, Warning};
use tunnelkeeper_daemon::backoff::{BUDGET, Backoff};
use tunnelkeeper_daemon::engine::{EngineEvent, FailureClass, Pushed, Report};
use tunnelkeeper_daemon::tunnel::ConnectSpec;
use tunnelkeeper_platform::fake::{Op, default_uplink};
use tunnelkeeper_platform::{DnsScope, Platform, PlatformError, Route, RouteVia, Uplink};
use tunnelkeeper_profile::Ipv6Leak;

#[tokio::test(start_paused = true)]
async fn admission_rules() {
    // ≤1 Tunnel per Profile.
    let h = H::new().await;
    h.connect(spec("a", None, &[])).await;
    let e = h
        .tunnels
        .connect(spec("a", None, &[]), h.conn)
        .await
        .unwrap_err();
    assert_eq!(code(e), ErrorCode::ProfileBusy);

    // ≤1 Full tunnel, known at connect from Profile routes.
    let h = H::new().await;
    h.connect(spec("full1", Some(&["0.0.0.0/0"]), &[])).await;
    let e = h
        .tunnels
        .connect(spec("full2", Some(&["0.0.0.0/0"]), &[]), h.conn)
        .await
        .unwrap_err();
    assert_eq!(code(e), ErrorCode::FullTunnelActive);

    // CIDR overlap, both connect orders.
    for (first, second) in [("10.0.0.0/8", "10.1.0.0/16"), ("10.1.0.0/16", "10.0.0.0/8")] {
        let h = H::new().await;
        h.connect(spec("x", Some(&[first]), &[])).await;
        let e = h
            .tunnels
            .connect(spec("y", Some(&[second]), &[]), h.conn)
            .await
            .unwrap_err();
        assert_eq!(code(e), ErrorCode::RouteOverlap, "{first} then {second}");
    }

    // Domain-suffix overlap, both orders; string-suffix without a dot is no overlap.
    for (first, second) in [
        ("corp.example", "EU.corp.example."),
        ("eu.corp.example", "corp.example"),
    ] {
        let h = H::new().await;
        h.connect(spec("x", Some(&["10.1.0.0/16"]), &[first])).await;
        let e = h
            .tunnels
            .connect(spec("y", Some(&["10.2.0.0/16"]), &[second]), h.conn)
            .await
            .unwrap_err();
        assert_eq!(code(e), ErrorCode::RouteOverlap, "{first} then {second}");
    }
    let h = H::new().await;
    h.connect(spec("x", Some(&["10.1.0.0/16"]), &["example.com"]))
        .await;
    h.connect(spec("y", Some(&["10.2.0.0/16"]), &["myexample.com"]))
        .await;

    // Split alongside Full, either order; default routes never overlap.
    for full_first in [true, false] {
        let h = H::new().await;
        let full = spec("full", Some(&["0.0.0.0/0", "::/0"]), &[]);
        let split = spec("split", Some(&["10.1.0.0/16"]), &["corp.example"]);
        let (a, b) = if full_first {
            (full, split)
        } else {
            (split, full)
        };
        h.connect(a).await;
        h.connect(b).await;
    }

    // A Full tunnel's specific routes still count.
    let h = H::new().await;
    h.connect(spec("full", Some(&["0.0.0.0/0", "10.0.0.0/8"]), &[]))
        .await;
    let e = h
        .tunnels
        .connect(spec("split", Some(&["10.2.0.0/16"]), &[]), h.conn)
        .await
        .unwrap_err();
    assert_eq!(code(e), ErrorCode::RouteOverlap);

    // Full known only at configuring → failed route_overlap; routes reverted.
    let h = H::new().await;
    h.up(spec("full1", None, &[]), pushed(&["0.0.0.0/0"], &[]))
        .await;
    let late = h.connect(spec("full2", None, &[])).await;
    h.event(&late, EngineEvent::Configured(pushed(&["0.0.0.0/0"], &[])))
        .await;
    let info = h.info(&late).await;
    assert_eq!(info.state, TunnelState::Failed);
    assert_eq!(info.reason, Some(FailReason::RouteOverlap));
    assert_eq!(h.os.state().tuns.len(), 1, "late Tunnel's tun reverted");

    // Pushed split overlap at configuring, either order.
    let h = H::new().await;
    h.up(spec("x", None, &[]), pushed(&["10.0.0.0/8"], &[]))
        .await;
    let y = h.connect(spec("y", None, &[])).await;
    h.event(&y, EngineEvent::Configured(pushed(&["10.9.0.0/16"], &[])))
        .await;
    assert_eq!(h.info(&y).await.reason, Some(FailReason::RouteOverlap));

    // A failed Tunnel is replaced by the next connect, no error; it frees its slot.
    let again = h.connect(spec("y", None, &[])).await;
    assert_ne!(again, y);
    assert!(h.tunnels.info(&y).await.is_none());
    // Exclude is CIDR subtraction, not exact-entry removal: a /8 minus the
    // live /16 is admitted next to it.
    let h = H::new().await;
    h.connect(spec("x", Some(&["10.1.0.0/16"]), &[])).await;
    let mut z = spec("z", Some(&["10.0.0.0/8"]), &[]);
    z.exclude = nets(&["10.1.0.0/16"]);
    h.connect(z).await;
    let h = H::new().await;
    h.connect(spec("x", Some(&["10.1.0.0/16"]), &[])).await;
    let mut w = spec("w", Some(&["10.0.0.0/8"]), &[]);
    w.exclude = nets(&["10.1.0.0/24"]);
    let e = h.tunnels.connect(w, h.conn).await.unwrap_err();
    assert_eq!(
        code(e),
        ErrorCode::RouteOverlap,
        "partial exclude still overlaps"
    );
}

#[tokio::test(start_paused = true)]
async fn no_retry_after_auth_failure() {
    for (class, reason) in [
        (FailureClass::Auth, FailReason::AuthFailed),
        (FailureClass::Unclassified, FailReason::EngineCrashed),
        (FailureClass::UnsupportedInput, FailReason::UnsupportedInput),
    ] {
        let h = H::new().await;
        let id = h.connect(spec("a", None, &[])).await;
        // Fake Gateway rejects once.
        h.event(&id, EngineEvent::Failed(class)).await;
        let info = h.info(&id).await;
        assert_eq!(info.state, TunnelState::Failed);
        assert_eq!(info.reason, Some(reason));
        wait(3600.0).await;
        h.os.set_uplink(Some(default_uplink()));
        wait(1.0).await;
        assert_eq!(h.engines.starts(&id), 1, "{class:?}: exactly one attempt");
        assert!(h.os.is_clean(), "{class:?}: reverted");
        // Failed stays listed until disconnected.
        h.tunnels.disconnect(&id).await.expect("disconnect");
        assert!(h.tunnels.info(&id).await.is_none());
    }
}

#[tokio::test(start_paused = true)]
async fn reconnect_only_on_transport_failure() {
    let h = H::new().await;
    let id = h
        .up(spec("a", None, &[]), pushed(&["10.0.0.0/8"], &[]))
        .await;
    h.event(&id, EngineEvent::Failed(FailureClass::Transport))
        .await;
    let info = h.info(&id).await;
    assert_eq!(info.state, TunnelState::Reconnecting);
    assert_eq!((info.attempt, info.retry_in_s), (Some(1), Some(2)));
    assert_eq!(h.engines.last(&id), Some(Call::Hold));

    // Backoff 2, 4, 8 s (jitter 0): no retry before, one retry after.
    for (n, secs) in [(2, 2.0), (3, 4.0), (4, 8.0)] {
        wait(secs - 0.1).await;
        assert_eq!(h.engines.starts(&id), n - 1, "not before {secs} s");
        wait(0.2).await;
        assert_eq!(h.engines.starts(&id), n, "retried after {secs} s");
        h.event(&id, EngineEvent::Failed(FailureClass::Transport))
            .await;
    }
    assert_eq!(h.info(&id).await.retry_in_s, Some(16));

    // Network change: counter reset, retry at once.
    h.os.set_uplink(Some(default_uplink()));
    wait(0.01).await;
    assert_eq!(h.engines.starts(&id), 5);
    assert_eq!(h.info(&id).await.retry_in_s, None);
    // Stale timer from before the change never fires a second retry.
    wait(20.0).await;
    assert_eq!(h.engines.starts(&id), 5);

    // Comes back up: backoff reset.
    h.event(&id, EngineEvent::Configured(pushed(&["10.0.0.0/8"], &[])))
        .await;
    assert_eq!(h.info(&id).await.state, TunnelState::Up);
    h.event(&id, EngineEvent::Failed(FailureClass::Transport))
        .await;
    assert_eq!(h.info(&id).await.retry_in_s, Some(2));

    // Keeps failing: reconnect_exhausted after 15 min of network-up time.
    let start = tokio::time::Instant::now();
    loop {
        let info = h.info(&id).await;
        if info.state == TunnelState::Failed {
            assert_eq!(info.reason, Some(FailReason::ReconnectExhausted));
            break;
        }
        let before = h.engines.starts(&id);
        wait(61.0).await;
        assert_eq!(h.engines.starts(&id), before + 1);
        h.event(&id, EngineEvent::Failed(FailureClass::Transport))
            .await;
    }
    let spent = start.elapsed();
    assert!(
        spent >= BUDGET && spent < BUDGET + Duration::from_secs(62),
        "{spent:?}"
    );
    assert!(h.os.is_clean(), "exhausted → reverted");

    // Transport failure before the first up also retries.
    let h = H::new().await;
    let id = h.connect(spec("b", None, &[])).await;
    h.event(&id, EngineEvent::Failed(FailureClass::Transport))
        .await;
    assert_eq!(h.info(&id).await.state, TunnelState::Reconnecting);
    wait(2.1).await;
    assert_eq!(h.engines.starts(&id), 2);
}

#[tokio::test(start_paused = true)]
async fn up_after_apply() {
    // Apply fails → never up, rolled back, failed.
    let mut h = H::new().await;
    let id = h.connect(spec("a", None, &[])).await;
    h.os.fail_next(Op::AddRoute);
    h.event(
        &id,
        EngineEvent::Configured(pushed(&["10.0.0.0/8", "10.1.0.0/16"], &["corp.example"])),
    )
    .await;
    let states: Vec<TunnelState> = h
        .drain()
        .into_iter()
        .filter_map(|e| match e {
            Event::Tunnel(t) => Some(t.state),
            _ => None,
        })
        .collect();
    assert!(!states.contains(&TunnelState::Up), "{states:?}");
    assert_eq!(h.info(&id).await.state, TunnelState::Failed);
    assert!(h.os.is_clean());

    // Apply succeeds → up, with routes, VIP and split DNS in place.
    let mut h = H::new().await;
    let id = h.connect(spec("a", None, &["extra.example"])).await;
    h.drain();
    h.event(
        &id,
        EngineEvent::Configured(pushed(&["10.0.0.0/8"], &["corp.example"])),
    )
    .await;
    let states: Vec<TunnelState> = h
        .drain()
        .into_iter()
        .filter_map(|e| match e {
            Event::Tunnel(t) => Some(t.state),
            _ => None,
        })
        .collect();
    assert_eq!(states, [TunnelState::Configuring, TunnelState::Up]);
    assert!(h.routes_into("10.0.0.0/8"));
    let os = h.os.state();
    assert_eq!(os.addresses.len(), 1);
    let dns = os.dns.values().next().expect("dns");
    assert_eq!(
        dns.scope,
        DnsScope::Match {
            domains: vec!["corp.example".into(), "extra.example".into()]
        }
    );
    assert_eq!(
        h.info(&id).await.gateway.as_deref(),
        Some("vpn.example.net")
    );
}

/// §C.arch T19: Split DNS the OS cannot install (no systemd-resolved) is
/// skipped; routes stay and the Tunnel still comes up.
#[tokio::test(start_paused = true)]
async fn split_dns_unsupported_skips_dns() {
    let h = H::new().await;
    let id = h.connect(spec("a", None, &[])).await;
    h.os.fail_next_with(
        Op::SetDns,
        PlatformError::Unsupported("split DNS needs systemd-resolved".into()),
    );
    h.event(
        &id,
        EngineEvent::Configured(pushed(&["10.0.0.0/8"], &["corp.example"])),
    )
    .await;
    let info = h.info(&id).await;
    assert_eq!(info.state, TunnelState::Up);
    assert_eq!(info.warnings, [Warning::DnsUnused], "V22: servers unused");
    assert!(h.routes_into("10.0.0.0/8"));
    assert!(h.os.state().dns.is_empty());
    // Disconnect still leaves the OS clean.
    h.tunnels.disconnect(&id).await.unwrap();
    assert!(h.os.is_clean());
}

#[tokio::test(start_paused = true)]
async fn reconnect_holds_routes() {
    let mut h = H::new().await;
    let id = h
        .up(spec("a", None, &[]), pushed(&["0.0.0.0/0"], &[]))
        .await;
    assert!(h.routes_into("::/0"), "IPv6 blackhole applied");
    let applied = h.os.state();
    h.event(&id, EngineEvent::Failed(FailureClass::Transport))
        .await;
    assert_eq!(h.info(&id).await.state, TunnelState::Reconnecting);
    assert_eq!(
        h.os.state(),
        applied,
        "routes + DNS held while reconnecting"
    );
    // Same push after reconnect: nothing re-applied, still up.
    wait(2.1).await;
    h.event(&id, EngineEvent::Configured(pushed(&["0.0.0.0/0"], &[])))
        .await;
    assert_eq!(h.info(&id).await.state, TunnelState::Up);
    assert_eq!(h.os.state(), applied);
    // Different push: replaced.
    h.event(&id, EngineEvent::Failed(FailureClass::Transport))
        .await;
    wait(2.1).await;
    h.event(
        &id,
        EngineEvent::Configured(pushed(&["10.0.0.0/8"], &["corp.example"])),
    )
    .await;
    assert!(h.routes_into("10.0.0.0/8") && !h.routes_into("0.0.0.0/0"));

    // Disconnect while reconnecting reverts at once and removes the Tunnel.
    h.event(&id, EngineEvent::Failed(FailureClass::Transport))
        .await;
    h.drain();
    let starts = h.engines.starts(&id);
    h.tunnels.disconnect(&id).await.expect("disconnect");
    assert!(h.os.is_clean());
    let events = h.drain();
    assert!(matches!(events.last(), Some(Event::TunnelRemoved { id: r, .. }) if *r == id));
    wait(10.0).await;
    assert_eq!(h.engines.starts(&id), starts, "no retry after disconnect");
}

#[tokio::test(start_paused = true)]
async fn engine_crash_cleanup() {
    let mut h = H::new().await;
    let ipsec = |p: &str| ConnectSpec {
        engine: Engine::Charon,
        ..spec(p, None, &[])
    };
    let a = h.up(ipsec("a"), pushed(&["10.1.0.0/16"], &[])).await;
    let b = h.up(ipsec("b"), pushed(&["10.2.0.0/16"], &[])).await;
    h.drain();
    h.reports
        .send(Report::Crashed {
            engine: Engine::Charon,
            tunnels: vec![a.clone(), b.clone()],
        })
        .expect("send");
    wait(0.01).await;
    let events = h.drain();
    let engine: Vec<&Event> = events
        .iter()
        .filter(|e| matches!(e, Event::Engine { .. }))
        .collect();
    assert_eq!(
        engine,
        [&Event::Engine {
            engine: Engine::Charon,
            state: EngineState::Crashed,
            tunnels: vec![a.clone(), b.clone()],
        }],
        "one engine event listing both Tunnels"
    );
    for id in [&a, &b] {
        let info = h.info(id).await;
        assert_eq!(info.state, TunnelState::Failed);
        assert_eq!(info.reason, Some(FailReason::EngineCrashed));
    }
    assert!(h.os.is_clean(), "routes + DNS reverted at once");
    wait(3600.0).await;
    assert_eq!((h.engines.starts(&a), h.engines.starts(&b)), (1, 1));
}

#[test]
fn backoff_schedule_and_budget() {
    let t0 = tokio::time::Instant::now();
    let mut b = Backoff::default();
    let secs: Vec<f64> = (0..7)
        .map(|_| b.fail(t0, true, 0.0).expect("within budget").as_secs_f64())
        .collect();
    assert_eq!(secs, [2.0, 4.0, 8.0, 16.0, 32.0, 60.0, 60.0]);

    let mut b = Backoff::default();
    assert_eq!(b.fail(t0, true, 1.0), Some(Duration::from_secs_f64(2.4)));
    assert_eq!(b.fail(t0, true, -1.0), Some(Duration::from_secs_f64(3.2)));

    // Only network-up time counts toward the 15 min budget.
    let mut b = Backoff::default();
    b.fail(t0, false, 0.0).expect("first");
    assert!(
        b.fail(t0 + Duration::from_secs(3600), true, 0.0).is_some(),
        "down time not counted"
    );
    assert!(
        b.fail(t0 + Duration::from_secs(3600) + BUDGET, true, 0.0)
            .is_none()
    );

    // A network change resets counter and clock.
    let mut b = Backoff::default();
    b.fail(t0, true, 0.0).expect("first");
    b.fail(t0 + BUDGET - Duration::from_secs(1), true, 0.0)
        .expect("in budget");
    b.network_changed(t0 + BUDGET, true);
    assert_eq!(b.attempt(), 0);
    assert_eq!(
        b.fail(t0 + BUDGET * 2 - Duration::from_secs(1), true, 0.0),
        Some(Duration::from_secs(2))
    );
}

/// §C.arch T18: Gateway host pin through the uplink, journalled with the
/// Tunnel's routes, moved (old out, new in) on network change.
#[tokio::test(start_paused = true)]
async fn gateway_pin_moves_on_network_change() {
    let gw = "203.0.113.10".parse().expect("ip");
    let pin = |up: &Uplink| Route::gateway_pin(gw, up);
    let mut full = pushed(&["0.0.0.0/0"], &[]);
    full.gateway_addr = Some(gw);
    let wifi = Uplink {
        iface: "en1".into(),
        gateway: "198.51.100.1".parse().expect("ip"),
    };

    let h = H::new().await;
    h.os.set_uplink(Some(default_uplink()));
    let id = h.up(spec("a", None, &[]), full.clone()).await;
    assert!(h.os.state().routes.contains(&pin(&default_uplink())));
    assert!(h.routes_into("0.0.0.0/0"));

    h.os.set_uplink(Some(wifi.clone()));
    wait(0.01).await;
    let routes = h.os.state().routes;
    assert!(
        routes.contains(&pin(&wifi)),
        "moved to the new uplink: {routes:#?}"
    );
    assert!(!routes.contains(&pin(&default_uplink())), "old pin gone");
    assert_eq!(h.info(&id).await.state, TunnelState::Up);

    // Network gone: the pin stays where it was.
    h.os.set_uplink(None);
    wait(0.01).await;
    assert!(h.os.state().routes.contains(&pin(&wifi)));

    h.tunnels.disconnect(&id).await.expect("disconnect");
    assert!(h.os.is_clean(), "pin reverted with the Tunnel");

    // The user's own route to the Gateway stays theirs.
    let h = H::new().await;
    h.os.set_uplink(Some(default_uplink()));
    let theirs = pin(&default_uplink());
    h.os.add_route(&theirs).await.expect("user route");
    let id = h.up(spec("a", None, &[]), full.clone()).await;
    h.tunnels.disconnect(&id).await.expect("disconnect");
    assert_eq!(
        h.os.state().routes.into_iter().collect::<Vec<_>>(),
        vec![theirs]
    );

    // No Gateway address, or an IPv6 one: no pin, Tunnel still comes up.
    for addr in [None, Some("2001:db8::10".parse().expect("ip"))] {
        let h = H::new().await;
        h.os.set_uplink(Some(default_uplink()));
        let mut p = full.clone();
        p.gateway_addr = addr;
        h.up(spec("a", None, &[]), p).await;
        assert!(
            h.os.state().routes.iter().all(|r| r.dest.addr() != gw),
            "{addr:?}: no pin"
        );
    }
}

/// IPv6 prefixes routed anywhere, as installed.
fn v6_routes(h: &H) -> Vec<IpNet> {
    h.os.state()
        .routes
        .into_iter()
        .filter(|r| r.dest.addr().is_ipv6())
        .map(|r| r.dest)
        .collect()
}

/// How many installed IPv6 routes hold `addr`.
fn v6_cover(h: &H, addr: &str) -> usize {
    let addr: IpAddr = addr.parse().expect("ip");
    v6_routes(h).iter().filter(|n| n.contains(&addr)).count()
}

/// V21 (L0 half; L1 → T28): an IPv4-only Full tunnel routes `::/0` minus
/// `exclude` into its tun unless `ipv6_leak = "allow"`; Split Tunnels never
/// touch IPv6 (§C.route T20).
#[tokio::test(start_paused = true)]
async fn ipv6_blackhole() {
    // IPv4-only Full: ::/0 into the tun, held while reconnecting, reverted.
    let h = H::new().await;
    let id = h
        .up(spec("a", None, &[]), pushed(&["0.0.0.0/0"], &[]))
        .await;
    assert!(h.routes_into("::/0"));
    h.event(&id, EngineEvent::Failed(FailureClass::Transport))
        .await;
    assert!(h.routes_into("::/0"), "held while reconnecting");
    h.tunnels.disconnect(&id).await.expect("disconnect");
    assert!(h.os.is_clean());

    // Blackhole cannot be added → never up (V19), the rest rolled back.
    let mut h = H::new().await;
    let id = h.connect(spec("a", None, &[])).await;
    let tun = h.os.state().tuns.first().cloned().expect("tun");
    let taken = Route {
        dest: "::/0".parse().expect("net"),
        via: RouteVia::Interface { iface: tun },
    };
    h.os.add_route(&taken).await.expect("pre-existing route");
    h.drain();
    h.event(&id, EngineEvent::Configured(pushed(&["0.0.0.0/0"], &[])))
        .await;
    let ups = h
        .drain()
        .into_iter()
        .filter(|e| matches!(e, Event::Tunnel(t) if t.state == TunnelState::Up))
        .count();
    assert_eq!(ups, 0);
    assert_eq!(h.info(&id).await.state, TunnelState::Failed);
    assert!(
        h.os.is_clean(),
        "rolled back; the tun took the taken route with it"
    );

    // ipv6_leak = "allow": no IPv6 route.
    let h = H::new().await;
    let allow = ConnectSpec {
        ipv6_leak: Ipv6Leak::Allow,
        ..spec("a", None, &[])
    };
    h.up(allow, pushed(&["0.0.0.0/0"], &[])).await;
    assert!(v6_routes(&h).is_empty());

    // Split: no IPv6 route, also with an IPv6 exclude.
    let h = H::new().await;
    let split = ConnectSpec {
        exclude: nets(&["fd00::/8"]),
        ..spec("a", None, &[])
    };
    h.up(split, pushed(&["10.0.0.0/8"], &["corp.example"]))
        .await;
    assert!(v6_routes(&h).is_empty());

    // Dual-stack Full (pushed ::/0): the pushed route only, no second one.
    let h = H::new().await;
    h.up(spec("a", None, &[]), pushed(&["0.0.0.0/0", "::/0"], &[]))
        .await;
    assert_eq!(v6_routes(&h), nets(&["::/0"]));

    // Exclude cuts the blackhole: excluded IPv6 stays reachable, rest covered once.
    let h = H::new().await;
    let lan = ConnectSpec {
        exclude: nets(&["fd00::/8"]),
        ..spec("a", None, &[])
    };
    h.up(lan, pushed(&["0.0.0.0/0"], &[])).await;
    assert_eq!(v6_cover(&h, "fd00::1"), 0);
    for addr in ["::1", "2001:db8::1", "fc00::1", "ffff::1"] {
        assert_eq!(v6_cover(&h, addr), 1, "{addr}");
    }

    // The Tunnel's own IPv6 routes are not added twice.
    let h = H::new().await;
    h.up(
        spec("a", None, &[]),
        pushed(&["0.0.0.0/0", "fd00::/8"], &[]),
    )
    .await;
    for addr in ["::1", "fd00::1", "ffff::1"] {
        assert_eq!(v6_cover(&h, addr), 1, "{addr}");
    }

    // IPv6 Gateway: no pin possible, so no blackhole (Engine transport stays out).
    let h = H::new().await;
    let mut p = pushed(&["0.0.0.0/0"], &[]);
    p.gateway_addr = Some("2001:db8::10".parse().expect("ip"));
    h.up(spec("a", None, &[]), p).await;
    assert!(v6_routes(&h).is_empty());
}

/// V22: a Split Tunnel with DNS servers but no match-domains installs no
/// DNS and carries `dns_unused` from its `up` event on; no servers, or
/// Full, never warns (§C.route T20).
#[tokio::test(start_paused = true)]
async fn split_dns_unused() {
    let mut h = H::new().await;
    let id = h.connect(spec("a", None, &[])).await;
    h.drain();
    h.event(&id, EngineEvent::Configured(pushed(&["10.0.0.0/8"], &[])))
        .await;
    let up = h
        .drain()
        .into_iter()
        .find_map(|e| match e {
            Event::Tunnel(t) if t.state == TunnelState::Up => Some(t),
            _ => None,
        })
        .expect("up event");
    assert_eq!(up.warnings, [Warning::DnsUnused]);
    assert!(h.os.state().dns.is_empty());

    // Held while reconnecting; a push with domains installs DNS and clears it.
    h.event(&id, EngineEvent::Failed(FailureClass::Transport))
        .await;
    assert_eq!(h.info(&id).await.warnings, [Warning::DnsUnused]);
    wait(2.1).await;
    h.event(
        &id,
        EngineEvent::Configured(pushed(&["10.0.0.0/8"], &["corp.example"])),
    )
    .await;
    let info = h.info(&id).await;
    assert_eq!(info.state, TunnelState::Up);
    assert!(info.warnings.is_empty());
    assert_eq!(h.os.state().dns.len(), 1);

    // Failed: reverted, warning gone with the plan.
    let h = H::new().await;
    let id = h
        .up(spec("a", None, &[]), pushed(&["10.0.0.0/8"], &[]))
        .await;
    h.event(&id, EngineEvent::Failed(FailureClass::Auth)).await;
    assert!(h.info(&id).await.warnings.is_empty());
    assert!(h.os.is_clean());

    // No servers: nothing unused. Full: DNS primary, never unused.
    let h = H::new().await;
    let mut none = pushed(&["10.0.0.0/8"], &[]);
    none.dns_servers.clear();
    let b = h.up(spec("b", None, &[]), none).await;
    assert!(h.info(&b).await.warnings.is_empty());
    let c = h
        .up(spec("c", None, &[]), pushed(&["0.0.0.0/0"], &[]))
        .await;
    assert!(h.info(&c).await.warnings.is_empty());
    assert_eq!(h.os.state().dns.len(), 1);
}

/// §C.arch T20: Tunnels on one Gateway share its host pin; a network change
/// moves it once; it goes only with the last of them.
#[tokio::test(start_paused = true)]
async fn gateway_pin_shared() {
    let gw: IpAddr = "203.0.113.10".parse().expect("ip");
    let pin = |up: &Uplink| Route::gateway_pin(gw, up);
    let on_gw = |routes: &[&str]| {
        let mut p = pushed(routes, &[]);
        p.gateway_addr = Some(gw);
        p
    };
    let wifi = Uplink {
        iface: "en1".into(),
        gateway: "198.51.100.1".parse().expect("ip"),
    };
    for full_first in [true, false] {
        let h = H::new().await;
        let a = h.up(spec("a", None, &[]), on_gw(&["0.0.0.0/0"])).await;
        let b = h
            .up(spec("b", None, &["corp.example"]), on_gw(&["10.1.0.0/16"]))
            .await;
        assert!(h.os.state().routes.contains(&pin(&default_uplink())));

        h.os.set_uplink(Some(wifi.clone()));
        wait(0.01).await;
        let routes = h.os.state().routes;
        assert!(routes.contains(&pin(&wifi)), "{routes:#?}");
        assert!(!routes.contains(&pin(&default_uplink())));
        for id in [&a, &b] {
            assert_eq!(h.info(id).await.state, TunnelState::Up);
        }

        let (first, last) = if full_first { (a, b) } else { (b, a) };
        h.tunnels.disconnect(&first).await.expect("disconnect");
        assert!(
            h.os.state().routes.contains(&pin(&wifi)),
            "pin stays for the other Tunnel"
        );
        h.tunnels.disconnect(&last).await.expect("disconnect");
        assert!(h.os.is_clean(), "last user removes the pin");
    }
}

/// V20: an effective route outside the negotiated traffic selectors fails
/// the Tunnel `routes_outside_policy`; nothing trimmed, nothing left applied.
#[tokio::test(start_paused = true)]
async fn routes_outside_policy() {
    // Profile routes reach past what the Gateway granted.
    let h = H::new().await;
    let id = h
        .connect(ConnectSpec {
            routes: Some(nets(&["10.1.0.0/16", "10.9.0.0/16"])),
            ..ipsec_spec("a", None)
        })
        .await;
    let granted = Pushed {
        selectors: Some(nets(&["10.1.0.0/16"])),
        ..pushed(&["10.1.0.0/16"], &[])
    };
    h.event(&id, EngineEvent::Configured(granted)).await;
    let info = h.info(&id).await;
    assert_eq!(info.state, TunnelState::Failed);
    assert_eq!(info.reason, Some(FailReason::RoutesOutsidePolicy));
    assert!(h.os.state().is_clean(), "{:?}", h.os.state());

    // An IPv6 route with IPv4-only selectors is outside too.
    let h = H::new().await;
    let id = h
        .connect(ConnectSpec {
            routes: Some(nets(&["10.1.0.0/16", "fd00::/8"])),
            ..ipsec_spec("a", None)
        })
        .await;
    let granted = Pushed {
        selectors: Some(nets(&["0.0.0.0/0"])),
        ..pushed(&[], &[])
    };
    h.event(&id, EngineEvent::Configured(granted)).await;
    assert_eq!(
        h.info(&id).await.reason,
        Some(FailReason::RoutesOutsidePolicy)
    );

    // Two selectors covering a route together: inside. A Full tunnel's IPv6
    // blackhole is not a route to check.
    let h = H::new().await;
    let id = h.connect(ipsec_spec("a", None)).await;
    let granted = Pushed {
        selectors: Some(nets(&["10.1.0.0/24", "10.1.1.0/24"])),
        ..pushed(&["10.1.0.0/23"], &[])
    };
    h.event(&id, EngineEvent::Configured(granted)).await;
    assert_eq!(h.info(&id).await.state, TunnelState::Up);
    let h = H::new().await;
    let full = Pushed {
        selectors: Some(nets(&["0.0.0.0/0"])),
        ..pushed(&["0.0.0.0/0"], &[])
    };
    h.up(ipsec_spec("a", None), full).await;
    assert!(h.routes_into("::/0"), "blackhole applied");

    // No selectors (not IPsec): nothing to check.
    let h = H::new().await;
    h.up(spec("a", None, &[]), pushed(&["10.9.0.0/16"], &[]))
        .await;
}

/// §C.arch T23: one charon holds one credential set, so IPsec Tunnels
/// coexist only when each has its own `remote_id` (`engine_busy` else).
#[tokio::test(start_paused = true)]
async fn ipsec_engine_busy() {
    let h = H::new().await;
    let busy = |r: Result<_, tunnelkeeper_api::ApiError>| r.err().map(code);
    let a = h.connect(ipsec_spec("a", None)).await;
    let r = h
        .tunnels
        .connect(ipsec_spec("b", Some("gw-b")), h.conn)
        .await;
    assert_eq!(
        busy(r),
        Some(ErrorCode::EngineBusy),
        "live Tunnel without remote_id"
    );
    h.connect(spec("o", None, &[])).await;

    // A failed Tunnel holds no credentials.
    h.event(&a, EngineEvent::Failed(FailureClass::Auth)).await;
    h.connect(ipsec_spec("b", Some("gw-b"))).await;
    let r = h.tunnels.connect(ipsec_spec("c", None), h.conn).await;
    assert_eq!(
        busy(r),
        Some(ErrorCode::EngineBusy),
        "new Tunnel without remote_id"
    );
    let r = h
        .tunnels
        .connect(ipsec_spec("c", Some("GW-B")), h.conn)
        .await;
    assert_eq!(busy(r), Some(ErrorCode::EngineBusy), "same remote_id");
    h.connect(ipsec_spec("d", Some("gw-d"))).await;
}

/// Kernel IPsec: no Engine opens the tun, the Daemon holds it (§C.arch T23).
#[tokio::test(start_paused = true)]
async fn daemon_holds_ipsec_tun() {
    let h = H::new().await;
    h.connect(ipsec_spec("a", None)).await;
    h.connect(spec("o", None, &[])).await;
    let s = h.os.state();
    assert_eq!((s.tuns.len(), s.held.len()), (2, 1));

    // Hold fails: the tun goes again, the Tunnel fails.
    let h = H::new().await;
    h.os.fail_next(Op::HoldTun);
    let id = h.connect(ipsec_spec("a", None)).await;
    assert_eq!(h.info(&id).await.reason, Some(FailReason::EngineCrashed));
    assert!(h.os.state().is_clean());
}
