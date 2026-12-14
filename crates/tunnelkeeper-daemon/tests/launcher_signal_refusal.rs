//! T42: B26, V34, V38 for Launcher signal refusal handling. Its own test
//! binary: tracing caches callsite interest across threads (see `no_secrets.rs`).
#![forbid(unsafe_code)]

use std::io;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use nix::errno::Errno;
use nix::sys::signal::Signal;
use nix::unistd::Pid;
use tunnelkeeper_api::wire::Engine;
use tunnelkeeper_daemon::launcher::{Exit, Spawn, Verified};

#[derive(Clone, Default)]
struct Logs(Arc<Mutex<Vec<u8>>>);

impl io::Write for Logs {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl Logs {
    fn text(&self) -> String {
        String::from_utf8(self.0.lock().unwrap().clone()).unwrap()
    }
}

fn capture_logs() -> (Logs, tracing::subscriber::DefaultGuard) {
    let logs = Logs::default();
    let writer = logs.clone();
    let subscriber = tracing_subscriber::fmt()
        .with_max_level(tracing::Level::INFO)
        .with_writer(move || writer.clone())
        .with_ansi(false)
        .finish();
    let guard = tracing::subscriber::set_default(subscriber);
    (logs, guard)
}

async fn wait_until(limit: Duration, mut pred: impl FnMut() -> bool) -> bool {
    let deadline = tokio::time::Instant::now() + limit;
    while tokio::time::Instant::now() < deadline {
        if pred() {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    pred()
}

#[tokio::test]
async fn refused_signal_and_stop_retries_while_child_lives() {
    let (logs, _guard) = capture_logs();
    let refuse = Arc::new(AtomicBool::new(true));
    let term_count = Arc::new(AtomicUsize::new(0));
    let kill_count = Arc::new(AtomicUsize::new(0));

    let refuse_cb = Arc::clone(&refuse);
    let term_cb = Arc::clone(&term_count);
    let kill_cb = Arc::clone(&kill_count);

    let mut spawn = Spawn::new(
        vec!["-c".into(), "exec sleep 30".into()],
        Arc::new(|s: &str| s.to_owned()),
    );
    spawn.grace = Duration::from_millis(350);
    spawn.signaler = Some(Arc::new(move |pid, sig| {
        match sig {
            Signal::SIGTERM => {
                term_cb.fetch_add(1, Ordering::SeqCst);
            }
            Signal::SIGKILL => {
                kill_cb.fetch_add(1, Ordering::SeqCst);
            }
            _ => {}
        }
        if refuse_cb.load(Ordering::SeqCst) {
            return Err(Errno::EPERM);
        }
        nix::sys::signal::kill(Pid::from_raw(pid), sig)
    }));

    let running = Verified::unchecked(Engine::Charon, "/bin/sh")
        .spawn(spawn)
        .unwrap();
    let pid = Pid::from_raw(i32::try_from(running.pid).unwrap());

    running.handle.signal(Signal::SIGUSR2);
    assert!(
        wait_until(Duration::from_secs(2), || logs.text().contains("SIGUSR2")).await,
        "SIGUSR2 refusal not logged: {}",
        logs.text()
    );
    let text = logs.text();
    assert!(text.contains("ERROR"), "{text}");
    assert!(text.contains("Engine signal refused"), "{text}");
    assert!(
        text.contains("EPERM") || text.contains("Operation not permitted"),
        "{text}"
    );
    assert!(
        tokio::time::timeout(Duration::from_millis(50), running.handle.exited())
            .await
            .is_err(),
        "exited() must stay pending while child lives"
    );
    assert!(nix::sys::signal::kill(pid, None).is_ok());

    running.handle.request_stop();
    tokio::time::sleep(Duration::from_millis(650)).await;
    assert!(
        wait_until(Duration::from_secs(2), || {
            term_count.load(Ordering::SeqCst) >= 2 && kill_count.load(Ordering::SeqCst) >= 3
        })
        .await,
        "expected retried SIGTERM and SIGKILL, got term={} kill={}",
        term_count.load(Ordering::SeqCst),
        kill_count.load(Ordering::SeqCst)
    );

    let text = logs.text();
    assert!(text.contains("SIGTERM"), "{text}");
    assert!(text.contains("SIGKILL"), "{text}");
    assert!(
        tokio::time::timeout(Duration::from_millis(50), running.handle.exited())
            .await
            .is_err(),
        "exited() must stay pending while SIGKILL is refused"
    );
    assert!(nix::sys::signal::kill(pid, None).is_ok());

    refuse.store(false, Ordering::SeqCst);
    let exit = tokio::time::timeout(Duration::from_secs(2), running.handle.exited())
        .await
        .expect("exit after refusal cleared");
    assert_eq!(
        exit,
        Exit {
            code: None,
            signal: Some(Signal::SIGKILL as i32),
            requested: true,
        }
    );
    assert!(nix::sys::signal::kill(pid, None).is_err());
}

#[tokio::test]
async fn dropping_all_handles_with_refused_kill_retries_without_spinning() {
    let (logs, _guard) = capture_logs();
    let refuse = Arc::new(AtomicBool::new(true));
    let kill_count = Arc::new(AtomicUsize::new(0));
    let total_count = Arc::new(AtomicUsize::new(0));

    let refuse_cb = Arc::clone(&refuse);
    let kill_cb = Arc::clone(&kill_count);
    let total_cb = Arc::clone(&total_count);

    let mut spawn = Spawn::new(
        vec!["-c".into(), "exec sleep 30".into()],
        Arc::new(|s: &str| s.to_owned()),
    );
    spawn.grace = Duration::from_millis(150);
    spawn.signaler = Some(Arc::new(move |pid, sig| {
        total_cb.fetch_add(1, Ordering::SeqCst);
        if sig == Signal::SIGKILL {
            kill_cb.fetch_add(1, Ordering::SeqCst);
        }
        if refuse_cb.load(Ordering::SeqCst) {
            return Err(Errno::EPERM);
        }
        nix::sys::signal::kill(Pid::from_raw(pid), sig)
    }));

    let running = Verified::unchecked(Engine::Charon, "/bin/sh")
        .spawn(spawn)
        .unwrap();
    let pid = Pid::from_raw(i32::try_from(running.pid).unwrap());
    drop(running);

    assert!(
        wait_until(Duration::from_secs(2), || kill_count.load(Ordering::SeqCst)
            >= 1)
        .await,
        "SIGKILL retry never started"
    );
    let before = total_count.load(Ordering::SeqCst);
    tokio::time::sleep(Duration::from_millis(350)).await;
    let delta = total_count.load(Ordering::SeqCst) - before;
    assert!(
        (2..=6).contains(&delta),
        "expected bounded retries (~3-4 in 350ms), got {delta}"
    );
    assert!(nix::sys::signal::kill(pid, None).is_ok());

    let text = logs.text();
    assert!(text.contains("ERROR"), "{text}");
    assert!(text.contains("Engine signal refused"), "{text}");

    refuse.store(false, Ordering::SeqCst);
    assert!(
        wait_until(Duration::from_secs(2), || {
            nix::sys::signal::kill(pid, None).is_err()
        })
        .await,
        "child did not exit after refusal cleared"
    );
}

#[tokio::test]
async fn esrch_on_exited_child_is_not_logged_as_error() {
    let (logs, _guard) = capture_logs();
    let seen = Arc::new(Mutex::new(Vec::new()));
    let seen_cb = Arc::clone(&seen);

    let mut spawn = Spawn::new(
        vec!["-c".into(), "exec sleep 30".into()],
        Arc::new(|s: &str| s.to_owned()),
    );
    spawn.grace = Duration::from_secs(5);
    spawn.signaler = Some(Arc::new(move |pid, sig| {
        seen_cb.lock().unwrap().push(sig);
        if sig == Signal::SIGTERM {
            let _ = nix::sys::signal::kill(Pid::from_raw(pid), Signal::SIGKILL);
        }
        Err(Errno::ESRCH)
    }));

    let running = Verified::unchecked(Engine::Charon, "/bin/sh")
        .spawn(spawn)
        .unwrap();

    running.handle.signal(Signal::SIGUSR2);
    assert!(
        wait_until(Duration::from_secs(2), || {
            seen.lock().unwrap().contains(&Signal::SIGUSR2)
        })
        .await,
        "SIGUSR2 never reached signaler"
    );

    let exit = tokio::time::timeout(Duration::from_secs(2), running.handle.stop())
        .await
        .expect("ESRCH on SIGTERM must skip grace and wait directly");
    assert!(exit.requested);
    assert_eq!(*seen.lock().unwrap(), [Signal::SIGUSR2, Signal::SIGTERM]);

    let text = logs.text();
    assert!(!text.contains(" ERROR "), "unexpected error log: {text}");
    assert!(
        !text.contains("Engine signal refused"),
        "ESRCH must not log refusal: {text}"
    );
}
