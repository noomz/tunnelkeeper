//! T22: V6, V7 for Engine output: logged only through the adapter's
//! redactor, under `engine.<name>`. Its own test binary: tracing caches
//! callsite interest across threads (see `no_secrets.rs`).
#![forbid(unsafe_code)]

use std::io;
use std::sync::{Arc, Mutex};

use tokio::sync::mpsc;
use tunnelkeeper_api::wire::Engine;
use tunnelkeeper_daemon::launcher::{Spawn, Verified};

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
async fn engine_output_logged_redacted_under_engine_target() {
    let logs = Logs::default();
    let writer = logs.clone();
    let subscriber = tracing_subscriber::fmt()
        .with_writer(move || writer.clone())
        .with_ansi(false)
        .finish();
    let _guard = tracing::subscriber::set_default(subscriber);
    let (tx, mut rx) = mpsc::unbounded_channel();
    let mut spawn = Spawn::new(
        vec!["-c".into(), "echo 'password=hunter2'; echo boom >&2".into()],
        Arc::new(|l: &str| l.replace("hunter2", "<redacted>")),
    );
    spawn.lines = Some(tx);
    let running = Verified::unchecked(Engine::Openvpn2, "/bin/sh")
        .spawn(spawn)
        .unwrap();
    running.handle.exited().await;
    let text = String::from_utf8(logs.0.lock().unwrap().clone()).unwrap();
    assert!(text.contains("engine.openvpn"), "{text}");
    assert!(text.contains("password=<redacted>"), "{text}");
    assert!(text.contains("boom"), "{text}");
    assert!(!text.contains("hunter2"), "{text}");
    // The adapter still gets the raw line to parse.
    let first = rx.recv().await.unwrap();
    let second = rx.recv().await.unwrap();
    assert!([first.text, second.text].contains(&"password=hunter2".to_owned()));
}
