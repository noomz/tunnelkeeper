//! T14: Daemon secret store. L0 on the Platform fake and a scripted fake
//! Engine. Test named per §V: V7 `secret_lifetime` (V6 is in `no_secrets.rs`).
#![forbid(unsafe_code)]

mod common;

use common::*;
use tunnelkeeper_api::wire::{
    AnswerValues, Event, FailReason, PromptField, PromptId, PromptInfo, PromptKind, TunnelId,
    TunnelState,
};
use tunnelkeeper_daemon::engine::{EngineEvent, FailureClass, PromptRequest};

const USER: &str = "user-Qm4r";
const PASSWORD: &str = "pw-Zq81x-secret";
const OTP: &str = "otp-551903";

fn field(name: &str) -> PromptField {
    PromptField {
        name: name.into(),
        label: None,
        secret: name != "username",
        one_time: name == "otp",
        blob: false,
    }
}

fn xauth() -> EngineEvent {
    EngineEvent::Prompt(PromptRequest {
        kind: PromptKind::Xauth,
        fields: vec![field("username"), field("password")],
        login_url: None,
        saml_server: None,
        gp_stage: None,
    })
}

fn otp() -> EngineEvent {
    EngineEvent::Prompt(PromptRequest {
        kind: PromptKind::Otp,
        fields: vec![field("otp")],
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
            .collect(),
    )
}

fn creds() -> AnswerValues {
    values(&[("username", USER), ("password", PASSWORD)])
}

fn opened(events: &[Event]) -> Vec<PromptInfo> {
    events
        .iter()
        .filter_map(|e| match e {
            Event::Prompt(p) => Some(p.clone()),
            _ => None,
        })
        .collect()
}

/// The one prompt opened since the last drain.
fn one_prompt(h: &mut H) -> PromptId {
    let prompts = opened(&h.drain());
    assert_eq!(prompts.len(), 1, "{prompts:?}");
    prompts[0].id.clone()
}

fn stored(kind: PromptKind, names: &[&str]) -> Vec<(PromptKind, String)> {
    names.iter().map(|n| (kind, (*n).to_string())).collect()
}

/// First connect: XAuth then OTP, both prompted; up.
async fn first_connect(h: &mut H, profile: &str) -> TunnelId {
    let id = h.connect(spec(profile, None, &[])).await;
    h.event(&id, xauth()).await;
    let p = one_prompt(h);
    h.tunnels.answer(h.conn, &p, creds()).await.expect("answer");
    h.event(&id, otp()).await;
    let p = one_prompt(h);
    h.tunnels
        .answer(h.conn, &p, values(&[("otp", OTP)]))
        .await
        .expect("answer");
    h.event(&id, EngineEvent::Configured(pushed(&["10.1.0.0/16"], &[])))
        .await;
    assert_eq!(h.info(&id).await.state, TunnelState::Up);
    id
}

#[tokio::test(start_paused = true)]
async fn secret_lifetime() {
    let mut h = H::new().await;

    // First connect always prompts; only reusable fields are kept.
    let id = first_connect(&mut h, "a").await;
    assert_eq!(
        h.tunnels.stored_fields(&id).await,
        stored(PromptKind::Xauth, &["password", "username"]),
        "one_time OTP never kept"
    );
    // A second XAuth round during the first connect would also prompt:
    // reuse is for reconnect/re-auth only.
    let id2 = h.connect(spec("b", None, &[])).await;
    h.event(&id2, xauth()).await;
    let p = one_prompt(&mut h);
    h.tunnels.answer(h.conn, &p, creds()).await.expect("answer");
    h.event(&id2, xauth()).await;
    assert_eq!(opened(&h.drain()).len(), 1, "first connect re-ask prompts");

    // Reconnect: stored XAuth answers go to the Engine, no prompt opened.
    h.event(&id, EngineEvent::Failed(FailureClass::Transport))
        .await;
    wait(3.0).await;
    assert_eq!(h.engines.starts(&id), 2);
    let answered = h.engines.answers().len();
    h.drain();
    h.event(&id, xauth()).await;
    assert!(opened(&h.drain()).is_empty(), "no prompt on reconnect");
    let answers = h.engines.answers();
    assert_eq!(answers.len(), answered + 1);
    assert_eq!(answers.last().expect("answer"), &(id.clone(), creds()));
    assert_eq!(h.info(&id).await.state, TunnelState::Reconnecting);

    // Transport failure before configured: a new session, not a rejection.
    h.event(&id, EngineEvent::Failed(FailureClass::Transport))
        .await;
    wait(5.0).await;
    assert_eq!(h.engines.starts(&id), 3);
    h.event(&id, xauth()).await;
    assert!(opened(&h.drain()).is_empty(), "still answered silently");

    // one_time OTP is never stored: prompted again.
    h.event(&id, otp()).await;
    let p = one_prompt(&mut h);
    h.tunnels
        .answer(h.conn, &p, values(&[("otp", "otp-000111")]))
        .await
        .expect("answer");

    // Same fields asked again in this session: stored secret rejected →
    // failed auth_failed, no fallback prompt, store wiped though listed.
    h.event(&id, xauth()).await;
    let events = h.drain();
    assert!(opened(&events).is_empty(), "no fallback prompt");
    let info = h.info(&id).await;
    assert_eq!(info.state, TunnelState::Failed);
    assert_eq!(info.reason, Some(FailReason::AuthFailed));
    assert!(
        h.tunnels.stored_fields(&id).await.is_empty(),
        "wiped at failed"
    );

    // Re-auth on an up Tunnel reuses too; any failure wipes.
    let id3 = first_connect(&mut h, "c").await;
    h.event(&id3, EngineEvent::Reauth).await;
    h.drain();
    h.event(&id3, xauth()).await;
    assert!(opened(&h.drain()).is_empty(), "no prompt on re-auth");
    h.event(&id3, EngineEvent::Resumed).await;
    assert_eq!(h.info(&id3).await.state, TunnelState::Up);
    h.event(&id3, EngineEvent::Failed(FailureClass::Unclassified))
        .await;
    assert_eq!(h.info(&id3).await.state, TunnelState::Failed);
    assert!(
        h.tunnels.stored_fields(&id3).await.is_empty(),
        "wiped at failed"
    );

    // tunnel_removed: the slot and its store are gone.
    h.tunnels.disconnect(&id2).await.expect("disconnect");
    assert!(h.tunnels.info(&id2).await.is_none());
    assert!(h.tunnels.stored_fields(&id2).await.is_empty());
}
