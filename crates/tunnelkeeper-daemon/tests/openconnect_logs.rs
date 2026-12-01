//! T25: V6 for openconnect output: login stdout (`COOKIE= HOST= …`) never
//! logged, the password and cookie patterns redacted, no secret in
//! reports. Its own test binary: tracing caches callsite interest across
//! threads (see `no_secrets.rs`).
#![forbid(unsafe_code)]

mod common;
#[path = "oc_fake/mod.rs"]
mod oc_fake;

use std::io;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use oc_fake::*;
use tokio::sync::mpsc;
use tunnelkeeper_api::wire::TunnelId;
use tunnelkeeper_daemon::engine::{EngineEvent, Report};
use tunnelkeeper_daemon::openconnect::Openconnect;

#[derive(Clone, Default)]
struct Logs(Arc<Mutex<Vec<u8>>>);

impl io::Write for Logs {
    fn write(&mut self, b: &[u8]) -> io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(b);
        Ok(b.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[tokio::test]
async fn openconnect_output_redacted() {
    let logs = Logs::default();
    let writer = logs.clone();
    let subscriber = tracing_subscriber::fmt()
        .with_max_level(tracing::Level::TRACE)
        .with_writer(move || writer.clone())
        .with_ansi(false)
        .finish();
    let _guard = tracing::subscriber::set_default(subscriber);

    let dir = tempfile::tempdir().unwrap();
    let d = dir.path();
    let login = login_ok(d, 0).replacen(
        "echo \"COOKIE=",
        "echo \"POST password=$pw\" >&2\n\
         echo 'Set-Cookie: portal-userauthcookie=PORTALSECRET; path=/' >&2\n\
         echo \"COOKIE=",
        1,
    );
    let seen = Arc::new(Mutex::new(Seen {
        scripts: vec![login, tunnel(d, 1, "tk0")].into(),
        ..Seen::default()
    }));
    let (tx, mut reports) = mpsc::unbounded_channel();
    let oc = Openconnect::spawn(Arc::new(FakeOc(seen)), config(), tx);
    let id = TunnelId::new(3, 1);
    oc.start(&id, &gp_spec(None), "tk0");
    let mut all = Vec::new();
    loop {
        let r = tokio::time::timeout(Duration::from_secs(10), reports.recv())
            .await
            .expect("report in time")
            .unwrap();
        let done = matches!(
            &r,
            Report::Tunnel {
                event: EngineEvent::Configured(_),
                ..
            }
        );
        if matches!(
            &r,
            Report::Tunnel {
                event: EngineEvent::Prompt(_),
                ..
            }
        ) {
            oc.answer(&id, values(&[("username", "bob"), ("password", PASSWORD)]));
        }
        all.push(r);
        if done {
            break;
        }
    }
    oc.stop(&id);
    tokio::time::sleep(Duration::from_millis(500)).await;
    let text = String::from_utf8(logs.0.lock().unwrap().clone()).unwrap();
    assert!(text.contains("engine.openconnect"), "{text}");
    assert!(text.contains("POST password=<redacted>"), "{text}");
    assert!(text.contains("portal-userauthcookie=<redacted>"), "{text}");
    for key in ["COOKIE", "HOST", "CONNECT_URL", "FINGERPRINT", "RESOLVE"] {
        assert!(text.contains(&format!("{key}=<redacted>")), "{key}: {text}");
    }
    let reported = format!("{all:?}");
    for secret in [PASSWORD, "SECRETCOOKIE", "PORTALSECRET", "pin-sha256"] {
        assert!(!text.contains(secret), "{secret} logged: {text}");
        assert!(!reported.contains(secret), "{secret} reported");
    }
}
