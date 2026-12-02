//! Running commands; every helper panics with the command's output on
//! failure, so a broken setup step names itself.

use std::process::{Command, Output, Stdio};
use std::time::{Duration, Instant};

pub fn output(prog: &str, args: &[&str]) -> Output {
    Command::new(prog)
        .args(args)
        .output()
        .unwrap_or_else(|e| panic!("{prog}: {e}"))
}

/// stdout of a command that must succeed.
pub fn run(prog: &str, args: &[&str]) -> String {
    let out = output(prog, args);
    assert!(
        out.status.success(),
        "{prog} {args:?}: {}\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).into_owned()
}

/// Best effort (cleanup): true when it ran and exited 0.
pub fn quiet(prog: &str, args: &[&str]) -> bool {
    Command::new(prog)
        .args(args)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
}

pub fn is_root() -> bool {
    run("id", &["-u"]).trim() == "0"
}

/// Polls `f` every 100 ms until true; panics after `timeout`.
pub fn eventually(what: &str, timeout: Duration, mut f: impl FnMut() -> bool) {
    let deadline = Instant::now() + timeout;
    while !f() {
        assert!(
            Instant::now() < deadline,
            "timed out after {timeout:?}: {what}"
        );
        std::thread::sleep(Duration::from_millis(100));
    }
}

/// Polls `f` every 100 ms until true or `timeout`; returns the last result.
pub fn poll(timeout: Duration, mut f: impl FnMut() -> bool) -> bool {
    let deadline = Instant::now() + timeout;
    loop {
        if f() {
            return true;
        }
        if Instant::now() >= deadline {
            return false;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
}

/// True when TK_L1_KEEP asks to keep per-test state.
pub fn keep() -> bool {
    std::env::var_os("TK_L1_KEEP").is_some_and(|v| v == "1")
}
