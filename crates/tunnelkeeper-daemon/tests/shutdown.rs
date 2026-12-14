//! T41: Daemon stop. L0 on the Platform fake and a scripted fake Engine.
//! Tests named per §V: V38 `sigterm_teardown` (L0 half; L1 → later),
//! `shutdown_deadline_still_reverts`, `shutdown_stuck_stop_still_reverts`.
//! Adapter halves: `launcher::procs_drain_waits_for_every_exit`,
//! `openvpn::drain_waits_for_exit`.
#![forbid(unsafe_code)]

mod common;

use std::io::ErrorKind;
use std::sync::Arc;
use std::time::Duration;

use common::*;
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::oneshot;
use tokio::time::Instant;
use tunnelkeeper_api::error::{ApiError, ErrorCode};
use tunnelkeeper_api::wire::{Command, Reply};
use tunnelkeeper_api::wire::{
    Event, PromptField, PromptKind, PromptOutcome, TunnelId, TunnelState,
};
use tunnelkeeper_daemon::engine::{EngineEvent, FailureClass, PromptRequest, Pushed};
use tunnelkeeper_daemon::run::serve_until_stopped;
use tunnelkeeper_daemon::server::{Caller, Handler, Limits};
use tunnelkeeper_platform::fake::default_uplink;
use tunnelkeeper_platform::{Route, Uplink};

const DEADLINE: Duration = Duration::from_secs(10);
/// The journal file with nothing outstanding.
const EMPTY_JOURNAL: &[u8] = b"{\"journal\":1}\n";

/// IPv4 Full push with a Gateway address: host pin + IPv6 blackhole.
fn full_pinned() -> (Pushed, Route) {
    let gw = "203.0.113.10".parse().expect("ip");
    let mut full = pushed(&["0.0.0.0/0"], &[]);
    full.gateway_addr = Some(gw);
    (full, Route::gateway_pin(gw, &default_uplink()))
}

fn assert_clean(h: &H) {
    let s = h.os.state();
    assert!(s.tuns.is_empty(), "tuns: {:?}", s.tuns);
    assert!(s.held.is_empty(), "held: {:?}", s.held);
    assert!(s.addresses.is_empty(), "addresses: {:?}", s.addresses);
    assert!(
        s.routes.is_empty(),
        "routes, pin, blackhole: {:?}",
        s.routes
    );
    assert!(s.dns.is_empty(), "dns: {:?}", s.dns);
    assert_eq!(h.state_dir_bytes(), EMPTY_JOURNAL, "journal emptied");
}

async fn assert_connect_refused(h: &H) {
    let e = h
        .tunnels
        .connect(spec("late", None, &[]), h.conn)
        .await
        .unwrap_err();
    assert_eq!(code(e), ErrorCode::DaemonStopping);
}

#[tokio::test(start_paused = true)]
async fn sigterm_teardown() {
    let mut h = H::new().await;
    h.os.set_uplink(Some(default_uplink()));
    let (full, pin) = full_pinned();
    let a = h.up(spec("full", None, &[]), full).await;
    let b = h
        .up(
            ipsec_spec("ipsec", Some("gw.example")),
            pushed(&["10.1.0.0/16"], &["corp.example"]),
        )
        .await;
    let c = h
        .up(
            spec("split", None, &[]),
            pushed(&["10.2.0.0/16"], &["eu.example"]),
        )
        .await;
    h.event(&c, EngineEvent::Failed(FailureClass::Transport))
        .await;
    assert_eq!(h.info(&c).await.state, TunnelState::Reconnecting);
    let d = h.connect(spec("prompting", None, &[])).await;
    let password = PromptRequest {
        kind: PromptKind::Password,
        fields: vec![PromptField {
            name: "password".into(),
            label: None,
            secret: true,
            one_time: false,
            blob: false,
        }],
        login_url: None,
        saml_server: None,
        gp_stage: None,
    };
    h.event(&d, EngineEvent::Prompt(password)).await;
    assert_eq!(h.info(&d).await.state, TunnelState::NeedsInput);

    let applied = h.os.state();
    assert_eq!(applied.tuns.len(), 4);
    assert_eq!(applied.held.len(), 1, "IPsec tun held by the Daemon");
    assert_eq!(applied.dns.len(), 3);
    assert!(!applied.addresses.is_empty());
    assert!(applied.routes.contains(&pin), "Gateway pin");
    assert!(h.routes_into("::/0"), "IPv6 blackhole");
    assert!(
        h.routes_into("10.2.0.0/16"),
        "reconnecting Tunnel holds its routes"
    );
    assert_ne!(h.state_dir_bytes(), EMPTY_JOURNAL);
    h.drain();

    let done = h.tunnels.shutdown(DEADLINE).await;
    assert!(done.left.is_empty(), "left: {:?}", done.left);
    assert!(done.drained);
    let cleanup = done.cleanup.expect("journal rewritten");
    assert!(cleanup.kept.is_empty());
    assert_eq!(cleanup.reverted, 0, "the state machine reverted everything");

    let all = [&a, &b, &c, &d];
    let before_drain = h.engines.drained_after().expect("drain awaited");
    assert_eq!(
        h.engines.calls().len(),
        before_drain,
        "drain after every stop"
    );
    for id in all {
        assert_eq!(h.engines.last(id), Some(Call::Stop), "{id:?}");
        assert!(h.tunnels.info(id).await.is_none());
    }
    assert_clean(&h);
    let events = h.drain();
    let mut removed: Vec<&TunnelId> = events
        .iter()
        .filter_map(|e| match e {
            Event::TunnelRemoved { id, reason } => {
                assert_eq!(reason, "disconnected");
                Some(id)
            }
            _ => None,
        })
        .collect();
    removed.sort();
    let mut want = all.to_vec();
    want.sort();
    assert_eq!(removed, want, "one tunnel_removed per Tunnel");
    assert!(
        events.iter().any(|e| matches!(
            e,
            Event::PromptClosed {
                outcome: PromptOutcome::Cancelled,
                ..
            }
        )),
        "open prompt cancelled"
    );
    assert_connect_refused(&h).await;
}

/// An Engine that never exits: Tunnels are gone and routes + DNS reverted,
/// but the stop is not drained by the deadline.
#[tokio::test(start_paused = true)]
async fn shutdown_deadline_still_reverts() {
    let h = H::new().await;
    h.os.set_uplink(Some(default_uplink()));
    let (full, pin) = full_pinned();
    let id = h.up(spec("full", None, &[]), full).await;
    assert!(h.os.state().routes.contains(&pin));
    assert!(h.routes_into("::/0"));
    let _never_exits = h.engines.stall_drain();

    let t0 = Instant::now();
    let done = h.tunnels.shutdown(DEADLINE).await;
    assert_eq!(t0.elapsed(), DEADLINE, "returned at the deadline");
    assert!(done.left.is_empty(), "left: {:?}", done.left);
    assert!(!done.drained);
    let cleanup = done.cleanup.expect("journal rewritten");
    assert!(cleanup.kept.is_empty());
    assert_eq!(cleanup.reverted, 0, "reverted before the Engine wait");
    assert_eq!(h.engines.last(&id), Some(Call::Stop));
    assert_eq!(h.engines.drained_after(), Some(h.engines.calls().len()));
    assert_clean(&h);
    assert_connect_refused(&h).await;
}

/// A stop that never returns: the deadline still ends the wait, the journal
/// reverts what the Tunnel kept, and nothing applies it again afterwards.
#[tokio::test(start_paused = true)]
async fn shutdown_stuck_stop_still_reverts() {
    let h = H::new().await;
    h.os.set_uplink(Some(default_uplink()));
    let (full, pin) = full_pinned();
    let id = h.up(spec("full", None, &[]), full.clone()).await;
    assert!(h.os.state().routes.contains(&pin));
    h.engines.stall_stop();

    let t0 = Instant::now();
    let done = h.tunnels.shutdown(DEADLINE).await;
    assert_eq!(t0.elapsed(), DEADLINE, "returned at the deadline");
    assert_eq!(done.left, std::slice::from_ref(&id));
    assert!(!done.drained);
    let cleanup = done.cleanup.expect("journal rewritten");
    assert!(cleanup.kept.is_empty());
    assert!(
        cleanup.reverted > 0,
        "the journal reverted what the Tunnel left"
    );
    assert_eq!(h.engines.drained_after(), None, "never reached");
    assert_clean(&h);

    // The leftover Tunnel still holds its pin: a network change or a late
    // report must not apply anything again.
    h.os.set_uplink(Some(Uplink {
        iface: "en1".into(),
        gateway: "198.51.100.1".parse().expect("ip"),
    }));
    wait(0.01).await;
    h.event(&id, EngineEvent::Configured(full)).await;
    wait(10.0).await;
    assert_clean(&h);
    assert_connect_refused(&h).await;
}

/// An adapter that cannot answer is not drained, though nothing timed out.
#[tokio::test(start_paused = true)]
async fn gone_adapter_is_not_drained() {
    let h = H::new().await;
    h.up(spec("a", None, &[]), pushed(&["10.1.0.0/16"], &[]))
        .await;
    h.engines.adapter_gone();
    let t0 = Instant::now();
    let done = h.tunnels.shutdown(DEADLINE).await;
    assert!(t0.elapsed() < DEADLINE);
    assert!(done.left.is_empty());
    assert!(!done.drained);
    assert!(done.cleanup.expect("journal rewritten").kept.is_empty());
    assert_clean(&h);
}

struct NoCommands;

impl Handler for NoCommands {
    async fn handle(&self, _: Caller, _: Command) -> Result<Reply, ApiError> {
        Err(ApiError::new(ErrorCode::BadRequest))
    }
}

/// The socket is served through the whole teardown and refuses only once
/// it ended: CLI `uninstall` reads a refused connect as "stopped".
#[tokio::test]
async fn socket_closes_after_teardown() {
    let h = H::new().await;
    let id = h
        .up(spec("a", None, &[]), pushed(&["10.1.0.0/16"], &[]))
        .await;
    let gate = h.engines.stall_drain();
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("tk.sock");
    let listener = UnixListener::bind(&path).expect("bind");
    let (stop_tx, stop_rx) = oneshot::channel::<()>();
    let (tunnels, hub) = (h.tunnels.clone(), h.hub.clone());
    let daemon = tokio::spawn(async move {
        let stop = async {
            let _ = stop_rx.await;
            "SIGTERM"
        };
        serve_until_stopped(
            listener,
            hub,
            Arc::new(NoCommands),
            Limits::default(),
            &tunnels,
            stop,
            Duration::from_secs(60),
        )
        .await
    });
    UnixStream::connect(&path).await.expect("served");

    stop_tx.send(()).expect("stop");
    for _ in 0..500 {
        if h.engines.drained_after().is_some() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(h.engines.drained_after().is_some(), "waiting for Engines");
    assert!(
        h.tunnels.info(&id).await.is_none(),
        "Tunnel already removed"
    );
    UnixStream::connect(&path)
        .await
        .expect("still served while Engines stop");
    assert_connect_refused(&h).await;

    gate.send(()).expect("release drain");
    let done = daemon.await.expect("serve task");
    assert!(done.drained && done.left.is_empty());
    let e = UnixStream::connect(&path).await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::ConnectionRefused, "{e}");
    assert_clean(&h);
}
