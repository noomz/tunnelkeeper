//! T14: V6 `no_secrets_in_wire_or_logs` (L0). Its own test binary: tracing
//! caches callsite interest across threads, so a test running beside it
//! with no subscriber could hide events from the thread-local one here.
#![forbid(unsafe_code)]

mod common;

use std::io;
use std::sync::{Arc, Mutex};

use common::*;
use tunnelkeeper_api::wire::{AnswerValues, Event, PromptField, PromptInfo, PromptKind};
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

#[derive(Clone, Default)]
struct Captured(Arc<Mutex<Vec<u8>>>);

impl io::Write for Captured {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0.lock().expect("lock").extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[tokio::test(start_paused = true)]
async fn no_secrets_in_wire_or_logs() {
    let logs = Captured::default();
    let writer = logs.clone();
    let subscriber = tracing_subscriber::fmt()
        .with_max_level(tracing::Level::TRACE)
        .with_ansi(false)
        .with_writer(move || writer.clone())
        .finish();
    let _guard = tracing::subscriber::set_default(subscriber);

    let mut h = H::new().await;
    let mut wire = Vec::new();
    let id = h.connect(spec("a", None, &[])).await;
    h.event(&id, xauth()).await;
    let events = h.drain();
    let p = opened(&events)[0].id.clone();
    wire.extend(events);
    // An invalid answer: its error names fields only.
    let bad = h
        .tunnels
        .answer(h.conn, &p, values(&[("password", PASSWORD)]))
        .await
        .expect_err("missing username");
    let bad = serde_json::to_string(&bad).expect("json");
    tracing::debug!(?bad, values = ?creds(), "client error; answer in Debug");
    h.tunnels.answer(h.conn, &p, creds()).await.expect("answer");
    h.event(&id, otp()).await;
    let events = h.drain();
    let p = opened(&events)[0].id.clone();
    wire.extend(events);
    h.tunnels
        .answer(h.conn, &p, values(&[("otp", OTP)]))
        .await
        .expect("answer");
    h.event(&id, EngineEvent::Configured(pushed(&["10.1.0.0/16"], &[])))
        .await;
    // Reconnect answered from the store; Engine output redacted while the
    // store holds them; then rejected (wiped).
    h.event(&id, EngineEvent::Failed(FailureClass::Transport))
        .await;
    wait(3.0).await;
    h.event(&id, xauth()).await;
    let engine_line = h
        .tunnels
        .redact(&id, &format!("charon: XAuth user {USER} pass {PASSWORD}"))
        .await;
    h.event(&id, xauth()).await;
    wire.extend(h.drain());

    let logs = String::from_utf8(logs.0.lock().expect("lock").clone()).expect("utf8");
    assert!(
        logs.contains("stored secret rejected"),
        "capture works: {logs}"
    );
    let wire = serde_json::to_string(&wire).expect("json");
    let disk = String::from_utf8_lossy(&h.state_dir_bytes()).into_owned();
    for secret in [USER, PASSWORD, OTP] {
        assert!(!wire.contains(secret), "{secret} in events");
        assert!(!logs.contains(secret), "{secret} in logs");
        assert!(!bad.contains(secret), "{secret} in error reply");
        assert!(!disk.contains(secret), "{secret} in state dir");
    }
    // Stored secrets are redacted from Engine output; the username is not a
    // secret field but is stored too, so it is redacted as well.
    assert!(!engine_line.contains(PASSWORD), "{engine_line}");
    assert!(engine_line.contains("<redacted>"), "{engine_line}");
}
