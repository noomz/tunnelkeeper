//! `tunnelkeeper engine-hook` (I.cli, T25): openconnect's `--script`. Writes
//! the allowlisted vpnc-script env as one JSON line to the fd named by
//! `TUNNELKEEPER_HOOK_FD` and exits 0. Changes nothing on the system (V2): the
//! Daemon applies what it reports.

use std::io::Write;
use std::process::ExitCode;

use tunnelkeeper_daemon::{engine_hook, launcher::HOOK_FD_ENV};

pub fn engine_hook() -> ExitCode {
    let vars = std::env::vars_os()
        .filter_map(|(k, v)| Some((k.into_string().ok()?, v.to_string_lossy().into_owned())));
    let line = engine_hook::encode(vars);
    if let Err(e) = send(&line) {
        // Exit 0 all the same: a failing `connect` hook makes openconnect
        // quit, and the Daemon times the start out anyway.
        eprintln!("tunnelkeeper engine-hook: {e}");
    }
    ExitCode::SUCCESS
}

/// Through `/dev/fd/N`: a new open of the inherited pipe, no unsafe fd
/// adoption.
fn send(line: &str) -> Result<(), String> {
    let fd: u32 = std::env::var(HOOK_FD_ENV)
        .ok()
        .and_then(|v| v.parse().ok())
        .ok_or_else(|| format!("{HOOK_FD_ENV} unset or not a number"))?;
    std::fs::OpenOptions::new()
        .write(true)
        .open(format!("/dev/fd/{fd}"))
        .and_then(|mut f| f.write_all(line.as_bytes()))
        .map_err(|e| format!("fd {fd}: {e}"))
}
