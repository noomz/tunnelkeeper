//! T13: prompt broker. L0 on the Platform fake and a scripted fake Engine.
//! Tests named per §V: V25 `prompt_first_answer_wins`, V31
//! `unanswered_prompt_fails`.
#![forbid(unsafe_code)]

mod common;

use std::collections::BTreeMap;

use common::*;
use tokio::sync::mpsc;
use tunnelkeeper_api::error::ErrorCode;
use tunnelkeeper_api::wire::{
    AnswerValues, DaemonMsg, Engine, Event, FailReason, PromptField, PromptId, PromptInfo,
    PromptKind, PromptOutcome, TunnelState,
};
use tunnelkeeper_daemon::engine::{EngineEvent, FailureClass, PromptRequest, Report};
use tunnelkeeper_daemon::tunnel::ConnectSpec;

fn field(name: &str) -> PromptField {
    PromptField {
        name: name.into(),
        label: None,
        secret: true,
        one_time: name == "otp",
        blob: false,
    }
}

fn req(kind: PromptKind, names: &[&str]) -> EngineEvent {
    EngineEvent::Prompt(PromptRequest {
        kind,
        fields: names.iter().map(|n| field(n)).collect(),
        login_url: None,
        saml_server: None,
        gp_stage: None,
    })
}

fn values(pairs: &[(&str, &str)]) -> AnswerValues {
    AnswerValues(
        pairs
            .iter()
            .map(|(k, v)| ((*k).into(), (*v).into()))
            .collect::<BTreeMap<_, _>>(),
    )
}

/// The prompts opened since the last drain.
fn opened(events: &[Event]) -> Vec<PromptInfo> {
    events
        .iter()
        .filter_map(|e| match e {
            Event::Prompt(p) => Some(p.clone()),
            _ => None,
        })
        .collect()
}

fn closed(events: &[Event]) -> Vec<(PromptId, PromptOutcome, Option<u64>)> {
    events
        .iter()
        .filter_map(|e| match e {
            Event::PromptClosed { id, outcome, by } => Some((id.clone(), *outcome, *by)),
            _ => None,
        })
        .collect()
}

/// Index of the first event matching `f`.
fn pos(events: &[Event], f: impl Fn(&Event) -> bool) -> usize {
    events.iter().position(f).expect("event published")
}

#[tokio::test(start_paused = true)]
async fn prompt_first_answer_wins() {
    let mut h = H::new().await;
    let id = h.connect(spec("a", None, &[])).await;
    h.drain();
    h.event(&id, req(PromptKind::Xauth, &["username", "password"]))
        .await;
    let events = h.drain();
    let [p] = opened(&events).try_into().expect("one prompt");
    assert_eq!(p.tunnel, id);
    assert_eq!(p.requested_by, Some(h.conn), "requested_by = connect conn");
    assert_eq!(p.expires_in_s, 120);
    let info = h.info(&id).await;
    assert_eq!(info.state, TunnelState::NeedsInput);
    assert_eq!(info.prompt.as_ref(), Some(&p.id));

    // Two Clients answer at once: exactly one wins, atomically.
    let good = || values(&[("username", "alice"), ("password", "hunter2")]);
    let (r1, r2) = tokio::join!(
        h.tunnels.answer(11, &p.id, good()),
        h.tunnels.answer(12, &p.id, good()),
    );
    let (winner, loser) = match (r1, r2) {
        (Ok(()), Err(e)) => (11, e),
        (Err(e), Ok(())) => (12, e),
        other => panic!("exactly one answer wins: {other:?}"),
    };
    assert_eq!(loser.code, ErrorCode::PromptClosed);
    let events = h.drain();
    assert_eq!(
        closed(&events),
        [(p.id.clone(), PromptOutcome::Answered, Some(winner))],
        "closed once, for every Client"
    );
    assert_eq!(
        h.engines.answers(),
        [(id.clone(), good())],
        "Engine got one answer"
    );
    let info = h.info(&id).await;
    assert_eq!(
        info.state,
        TunnelState::Connecting,
        "back to the state it interrupted"
    );
    assert_eq!(info.prompt, None);

    // Answer values never reach the wire (V6).
    let wire = serde_json::to_string(&events).expect("json");
    assert!(!wire.contains("hunter2") && !wire.contains("alice"));

    // Late answer: prompt_closed. Never issued: no_such_prompt.
    let late = h.tunnels.answer(13, &p.id, good()).await.unwrap_err();
    assert_eq!(late.code, ErrorCode::PromptClosed);
    for unknown in [
        PromptId::new(7, 99),
        PromptId("p7.01".into()),
        PromptId::new(6, 1),
    ] {
        let e = h.tunnels.answer(13, &unknown, good()).await.unwrap_err();
        assert_eq!(e.code, ErrorCode::NoSuchPrompt, "{unknown}");
    }

    // Next XAuth round = new id; an answer names its prompt, so the old id
    // never answers the new one.
    h.event(&id, req(PromptKind::Otp, &["otp"])).await;
    let [p2] = opened(&h.drain()).try_into().expect("one prompt");
    assert_ne!(p2.id, p.id);
    let stale = h
        .tunnels
        .answer(11, &p.id, values(&[("otp", "123456")]))
        .await;
    assert_eq!(stale.unwrap_err().code, ErrorCode::PromptClosed);
    assert_eq!(h.info(&id).await.prompt, Some(p2.id.clone()));
}

#[tokio::test(start_paused = true)]
async fn answer_invalid_keeps_prompt_open() {
    let mut h = H::new().await;
    let id = h.connect(spec("a", None, &[])).await;
    h.event(&id, req(PromptKind::Password, &["username", "password"]))
        .await;
    let [p] = opened(&h.drain()).try_into().expect("one prompt");
    let e = h
        .tunnels
        .answer(1, &p.id, values(&[("username", ""), ("pin", "s3cret")]))
        .await
        .unwrap_err();
    assert_eq!(e.code, ErrorCode::AnswerInvalid);
    assert_eq!(
        e.errors,
        [
            "empty field: username",
            "missing field: password",
            "unknown field: pin"
        ]
    );
    assert!(!e.to_string().contains("s3cret"), "errors name fields only");
    assert!(closed(&h.drain()).is_empty(), "prompt stays open");
    assert!(h.engines.answers().is_empty());
    h.tunnels
        .answer(1, &p.id, values(&[("username", "u"), ("password", "p")]))
        .await
        .expect("valid answer");
}

#[tokio::test(start_paused = true)]
async fn unanswered_prompt_fails() {
    // Mid-life: re-auth prompt unanswered → failed auth_needed, no retry.
    let mut h = H::new().await;
    let id = h
        .up(spec("a", None, &[]), pushed(&["10.0.0.0/8"], &[]))
        .await;
    h.event(&id, EngineEvent::Reauth).await;
    h.event(&id, req(PromptKind::Otp, &["otp"])).await;
    let [p] = opened(&h.drain()).try_into().expect("one prompt");
    assert_eq!(
        p.requested_by,
        Some(h.conn),
        "mid-life prompt names the connect conn"
    );
    wait(119.0).await;
    assert_eq!(h.info(&id).await.state, TunnelState::NeedsInput);
    wait(2.0).await;
    let events = h.drain();
    assert_eq!(
        closed(&events),
        [(p.id.clone(), PromptOutcome::Timeout, None)]
    );
    let failed = pos(
        &events,
        |e| matches!(e, Event::Tunnel(t) if t.state == TunnelState::Failed),
    );
    assert!(pos(&events, |e| matches!(e, Event::PromptClosed { .. })) < failed);
    let info = h.info(&id).await;
    assert_eq!(info.reason, Some(FailReason::AuthNeeded));
    assert!(h.os.is_clean());
    let late = h.tunnels.answer(1, &p.id, values(&[("otp", "1")])).await;
    assert_eq!(late.unwrap_err().code, ErrorCode::PromptClosed);
    wait(3600.0).await;
    assert_eq!(h.engines.starts(&id), 1, "no retry");
    assert!(h.engines.answers().is_empty());

    // Connect-time prompt too.
    let h = H::new().await;
    let id = h.connect(spec("a", None, &[])).await;
    h.event(&id, req(PromptKind::Password, &["password"])).await;
    wait(121.0).await;
    assert_eq!(h.info(&id).await.reason, Some(FailReason::AuthNeeded));

    // SAML waits 300 s.
    let h = H::new().await;
    let id = h.connect(spec("a", None, &[])).await;
    let saml = EngineEvent::Prompt(PromptRequest {
        kind: PromptKind::Saml,
        fields: vec![field("cookie")],
        login_url: Some("https://idp.example.net/login".into()),
        saml_server: None,
        gp_stage: None,
    });
    h.event(&id, saml).await;
    wait(299.0).await;
    assert_eq!(h.info(&id).await.state, TunnelState::NeedsInput);
    wait(2.0).await;
    assert_eq!(h.info(&id).await.reason, Some(FailReason::AuthNeeded));

    // A notice times out without failing: dismissed, Tunnel goes on.
    let mut h = H::new().await;
    let id = h
        .up(spec("a", None, &[]), pushed(&["10.0.0.0/8"], &[]))
        .await;
    h.event(&id, req(PromptKind::Notice, &[])).await;
    let [p] = opened(&h.drain()).try_into().expect("one prompt");
    wait(61.0).await;
    assert_eq!(closed(&h.drain()), [(p.id, PromptOutcome::Timeout, None)]);
    assert_eq!(h.info(&id).await.state, TunnelState::Up);
    assert_eq!(h.engines.answers(), [(id.clone(), AnswerValues::default())]);
    assert!(h.routes_into("10.0.0.0/8"));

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
async fn prompt_cancelled_when_tunnel_moves_on() {
    let ipsec = |p: &str| ConnectSpec {
        engine: Engine::Charon,
        ..spec(p, None, &[])
    };
    // Engine failure: prompt_closed cancelled, then the failed Tunnel.
    let mut h = H::new().await;
    let id = h.connect(spec("a", None, &[])).await;
    h.event(&id, req(PromptKind::Password, &["password"])).await;
    let [p] = opened(&h.drain()).try_into().expect("one prompt");
    h.event(&id, EngineEvent::Failed(FailureClass::Auth)).await;
    let events = h.drain();
    assert_eq!(
        closed(&events),
        [(p.id.clone(), PromptOutcome::Cancelled, None)]
    );
    let failed = pos(
        &events,
        |e| matches!(e, Event::Tunnel(t) if t.state == TunnelState::Failed),
    );
    assert_eq!(pos(&events, |e| matches!(e, Event::PromptClosed { .. })), 0);
    assert!(failed > 0);
    assert_eq!(h.info(&id).await.reason, Some(FailReason::AuthFailed));
    // Its deadline later fires on a closed prompt: nothing happens.
    wait(200.0).await;
    assert!(h.drain().is_empty());

    // Disconnect: cancelled before tunnel_removed.
    let id = h.connect(spec("b", None, &[])).await;
    h.event(&id, req(PromptKind::Password, &["password"])).await;
    let [p] = opened(&h.drain()).try_into().expect("one prompt");
    h.tunnels.disconnect(&id).await.expect("disconnect");
    let events = h.drain();
    assert_eq!(closed(&events), [(p.id, PromptOutcome::Cancelled, None)]);
    assert!(matches!(events.last(), Some(Event::TunnelRemoved { .. })));

    // Engine moved on (configured without an answer): cancelled.
    let id = h.connect(spec("c", None, &[])).await;
    h.event(&id, req(PromptKind::Password, &["password"])).await;
    let [p] = opened(&h.drain()).try_into().expect("one prompt");
    h.event(&id, EngineEvent::Configured(pushed(&["10.3.0.0/16"], &[])))
        .await;
    assert_eq!(closed(&h.drain()), [(p.id, PromptOutcome::Cancelled, None)]);
    assert_eq!(h.info(&id).await.state, TunnelState::Up);

    // New prompt while one is open: the old one is cancelled.
    let id = h.connect(spec("d", None, &[])).await;
    h.event(&id, req(PromptKind::Xauth, &["password"])).await;
    h.event(&id, req(PromptKind::Xauth, &["otp"])).await;
    let events = h.drain();
    let [p1, p2] = opened(&events).try_into().expect("two prompts");
    assert_eq!(closed(&events), [(p1.id, PromptOutcome::Cancelled, None)]);
    assert_eq!(h.info(&id).await.prompt, Some(p2.id));

    // charon crash: every prompt on it cancelled.
    let mut h = H::new().await;
    let a = h.connect(ipsec("a")).await;
    h.event(&a, req(PromptKind::Psk, &["psk"])).await;
    h.drain();
    h.reports
        .send(Report::Crashed {
            engine: Engine::Charon,
            tunnels: vec![a.clone()],
        })
        .expect("send");
    wait(0.01).await;
    let events = h.drain();
    assert_eq!(closed(&events).len(), 1);
    assert_eq!(closed(&events)[0].1, PromptOutcome::Cancelled);
    assert_eq!(h.info(&a).await.prompt, None);
}

#[tokio::test(start_paused = true)]
async fn unrepresentable_prompt_is_unsupported_input() {
    let saml_no_url = EngineEvent::Prompt(PromptRequest {
        kind: PromptKind::Saml,
        fields: vec![field("cookie")],
        login_url: None,
        saml_server: None,
        gp_stage: None,
    });
    for bad in [
        saml_no_url,
        req(PromptKind::Password, &[]),
        req(PromptKind::Xauth, &["password", "password"]),
    ] {
        let mut h = H::new().await;
        let id = h.connect(spec("a", None, &[])).await;
        h.event(&id, bad).await;
        let events = h.drain();
        assert!(opened(&events).is_empty(), "no prompt raised");
        let info = h.info(&id).await;
        assert_eq!(info.state, TunnelState::Failed);
        assert_eq!(
            info.reason,
            Some(FailReason::UnsupportedInput),
            "never auth_failed"
        );
        wait(3600.0).await;
        assert_eq!(h.engines.starts(&id), 1, "no retry");
    }
}

#[tokio::test(start_paused = true)]
async fn snapshot_shows_time_left() {
    let h = H::new().await;
    let id = h.connect(spec("a", None, &[])).await;
    h.event(&id, req(PromptKind::Password, &["password"])).await;
    wait(100.0).await;
    let (tx, mut rx) = mpsc::channel(16);
    let writer = tokio::spawn(async {}).abort_handle();
    h.hub.attach(0, tx, writer).expect("attach");
    let Some(DaemonMsg::Snapshot(s)) = rx.recv().await else {
        panic!("snapshot first");
    };
    let [p] = s.prompts.try_into().expect("one prompt");
    assert_eq!(p.expires_in_s, 20);
    assert_eq!(s.tunnels[0].prompt, Some(p.id));
}
