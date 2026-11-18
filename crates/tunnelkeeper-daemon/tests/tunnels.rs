//! T12: Tunnel state machine, failure classification, backoff, admission.
//! L0 on the in-memory Platform fake and a scripted fake Engine (V11).
//! Tests named per §V: V3 `no_retry_after_auth_failure`, V4
//! `reconnect_only_on_transport_failure`, V18 `admission_rules`, V19
//! `up_after_apply`, V23 `reconnect_holds_routes` (L0 half), V31
//! `unanswered_prompt_fails`, V34 `engine_crash_cleanup` (L0 half).
#![forbid(unsafe_code)]

use std::sync::{Arc, Mutex};
use std::time::Duration;

use tempfile::TempDir;
use tokio::sync::mpsc;
use tunnelkeeper_api::error::ErrorCode;
use tunnelkeeper_api::wire::{
    DaemonMsg, Engine, EngineState, Event, FailReason, TunnelId, TunnelInfo, TunnelState,
};
use tunnelkeeper_daemon::backoff::{BUDGET, Backoff};
use tunnelkeeper_daemon::engine::{EngineEvent, Engines, FailureClass, Pushed, Report};
use tunnelkeeper_daemon::hub::Hub;
use tunnelkeeper_daemon::journal::Journal;
use tunnelkeeper_daemon::tunnel::ConnectSpec;
use tunnelkeeper_daemon::tunnels::Tunnels;
use tunnelkeeper_platform::fake::{FakePlatform, Op, default_uplink};
use tunnelkeeper_platform::{DnsScope, RouteVia};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Call {
    Start,
    Stop,
}

/// Records what the driver asked of the Engine; the test plays the Engine
/// by sending [`Report`]s.
#[derive(Clone, Default)]
struct FakeEngines(Arc<Mutex<Vec<(Call, TunnelId)>>>);

impl FakeEngines {
    fn starts(&self, id: &TunnelId) -> usize {
        let calls = self.0.lock().expect("lock");
        calls
            .iter()
            .filter(|(c, i)| *c == Call::Start && i == id)
            .count()
    }

    fn last(&self, id: &TunnelId) -> Option<Call> {
        let calls = self.0.lock().expect("lock");
        calls.iter().rev().find(|(_, i)| i == id).map(|(c, _)| *c)
    }
}

impl Engines for FakeEngines {
    async fn start(&self, id: &TunnelId, _spec: &ConnectSpec, _tun: &str) {
        self.0.lock().expect("lock").push((Call::Start, id.clone()));
    }

    async fn stop(&self, id: &TunnelId) {
        self.0.lock().expect("lock").push((Call::Stop, id.clone()));
    }
}

struct H {
    os: FakePlatform,
    engines: FakeEngines,
    tunnels: Arc<Tunnels<FakePlatform, FakeEngines>>,
    reports: mpsc::UnboundedSender<Report>,
    events: mpsc::Receiver<DaemonMsg>,
    _dir: TempDir,
}

impl H {
    async fn new() -> Self {
        let dir = tempfile::tempdir().expect("tempdir");
        let os = FakePlatform::new();
        let (journal, _) = Journal::open(&dir.path().join("journal"), &os)
            .await
            .expect("journal");
        let hub = Arc::new(Hub::new(7));
        let (tx, events) = mpsc::channel(4096);
        let writer = tokio::spawn(async {}).abort_handle();
        hub.attach(0, tx, writer).expect("attach");
        let engines = FakeEngines::default();
        let tunnels = Tunnels::new(os.clone(), engines.clone(), hub, journal, || 0.0).await;
        let (reports, rx) = mpsc::unbounded_channel();
        tokio::spawn(tunnels.clone().run(rx));
        Self {
            os,
            engines,
            tunnels,
            reports,
            events,
            _dir: dir,
        }
    }

    async fn connect(&self, spec: ConnectSpec) -> TunnelId {
        self.tunnels.connect(spec).await.expect("connect")
    }

    async fn event(&self, id: &TunnelId, event: EngineEvent) {
        self.tunnels
            .report(Report::Tunnel {
                id: id.clone(),
                event,
            })
            .await;
    }

    /// Connect and bring up with `pushed`.
    async fn up(&self, spec: ConnectSpec, pushed: Pushed) -> TunnelId {
        let id = self.connect(spec).await;
        self.event(&id, EngineEvent::Configured(pushed)).await;
        assert_eq!(self.info(&id).await.state, TunnelState::Up);
        id
    }

    async fn info(&self, id: &TunnelId) -> TunnelInfo {
        self.tunnels.info(id).await.expect("tunnel listed")
    }

    /// Every event published so far (snapshot skipped).
    fn drain(&mut self) -> Vec<Event> {
        let mut out = Vec::new();
        while let Ok(msg) = self.events.try_recv() {
            if let DaemonMsg::Event(frame) = msg {
                out.push(frame.event);
            }
        }
        out
    }

    fn routes_into(&self, tun_routes: &str) -> bool {
        let net = tun_routes.parse().expect("net");
        self.os.state().routes.iter().any(|r| {
            r.dest == net
                && matches!(&r.via, RouteVia::Interface { iface } if iface.starts_with("tun"))
        })
    }
}

/// Let the run loop and timers catch up (paused clock auto-advances).
async fn wait(secs: f64) {
    tokio::time::sleep(Duration::from_secs_f64(secs)).await;
}

fn nets(list: &[&str]) -> Vec<ipnet::IpNet> {
    list.iter().map(|s| s.parse().expect("net")).collect()
}

fn spec(profile: &str, routes: Option<&[&str]>, domains: &[&str]) -> ConnectSpec {
    ConnectSpec {
        profile: profile.into(),
        engine: Engine::Openvpn2,
        routes: routes.map(nets),
        exclude: Vec::new(),
        dns_servers: None,
        dns_domains: domains.iter().map(|d| (*d).into()).collect(),
    }
}

fn pushed(routes: &[&str], domains: &[&str]) -> Pushed {
    Pushed {
        gateway: Some("vpn.example.net".into()),
        addresses: nets(&["10.255.0.2/24"]),
        routes: nets(routes),
        dns_servers: vec!["10.255.0.1".parse().expect("ip")],
        dns_domains: domains.iter().map(|d| (*d).into()).collect(),
    }
}

fn code(e: tunnelkeeper_api::ApiError) -> ErrorCode {
    e.code
}

#[tokio::test(start_paused = true)]
async fn admission_rules() {
    // ≤1 Tunnel per Profile.
    let h = H::new().await;
    h.connect(spec("a", None, &[])).await;
    let e = h.tunnels.connect(spec("a", None, &[])).await.unwrap_err();
    assert_eq!(code(e), ErrorCode::ProfileBusy);

    // ≤1 Full tunnel, known at connect from Profile routes.
    let h = H::new().await;
    h.connect(spec("full1", Some(&["0.0.0.0/0"]), &[])).await;
    let e = h
        .tunnels
        .connect(spec("full2", Some(&["0.0.0.0/0"]), &[]))
        .await
        .unwrap_err();
    assert_eq!(code(e), ErrorCode::FullTunnelActive);

    // CIDR overlap, both connect orders.
    for (first, second) in [("10.0.0.0/8", "10.1.0.0/16"), ("10.1.0.0/16", "10.0.0.0/8")] {
        let h = H::new().await;
        h.connect(spec("x", Some(&[first]), &[])).await;
        let e = h
            .tunnels
            .connect(spec("y", Some(&[second]), &[]))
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
            .connect(spec("y", Some(&["10.2.0.0/16"]), &[second]))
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
        .connect(spec("split", Some(&["10.2.0.0/16"]), &[]))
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
    let e = h.tunnels.connect(w).await.unwrap_err();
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
    assert_eq!(h.engines.last(&id), Some(Call::Stop));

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

#[tokio::test(start_paused = true)]
async fn reconnect_holds_routes() {
    let mut h = H::new().await;
    let id = h
        .up(spec("a", None, &[]), pushed(&["0.0.0.0/0"], &[]))
        .await;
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
async fn unanswered_prompt_fails() {
    let h = H::new().await;
    let id = h
        .up(spec("a", None, &[]), pushed(&["10.0.0.0/8"], &[]))
        .await;
    h.event(&id, EngineEvent::Reauth).await;
    h.event(&id, EngineEvent::NeedsInput).await;
    assert_eq!(h.info(&id).await.state, TunnelState::NeedsInput);
    h.tunnels.prompt_expired(&id).await;
    let info = h.info(&id).await;
    assert_eq!(info.state, TunnelState::Failed);
    assert_eq!(info.reason, Some(FailReason::AuthNeeded));
    assert!(h.os.is_clean());
    wait(3600.0).await;
    assert_eq!(h.engines.starts(&id), 1, "no retry");

    // Answered re-auth resumes up with routes kept.
    let h = H::new().await;
    let id = h
        .up(spec("a", None, &[]), pushed(&["10.0.0.0/8"], &[]))
        .await;
    h.event(&id, EngineEvent::Reauth).await;
    assert_eq!(h.info(&id).await.state, TunnelState::Reauth);
    h.event(&id, EngineEvent::Resumed).await;
    assert_eq!(h.info(&id).await.state, TunnelState::Up);
    assert!(h.routes_into("10.0.0.0/8"));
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
