//! Single binary: `daemon run` is the launchd/systemd entry; every other subcommand is a CLI Client of the Daemon API.
#![forbid(unsafe_code)]
use std::process::ExitCode;

mod hip;
mod hook;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    match args.as_slice() {
        ["daemon", "run"] => daemon_run(),
        ["engine-hook", ..] => hook::engine_hook(),
        ["hip-report", rest @ ..] => hip::hip_report(rest),
        // openconnect execs its `--csd-wrapper` (us) with HIP argv only.
        [first, ..] if hip::FIRST_ARGS.contains(first) => hip::hip_report(&args),
        _ => {
            eprintln!("tunnelkeeper: not implemented yet");
            ExitCode::from(2)
        }
    }
}

/// Logs go to stderr: journald on Linux (§C.arch). macOS should log to
/// `/Library/Logs/tunnelkeeper/daemon.log` with daily rotation; until that
/// lands, stderr ends up in launchd's `launchd.log`.
fn daemon_run() -> ExitCode {
    tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_ansi(false)
        .init();
    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(e) => {
            eprintln!("tunnelkeeper: runtime: {e}");
            return ExitCode::FAILURE;
        }
    };
    match runtime.block_on(tunnelkeeper_daemon::run::run(Default::default())) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            tracing::error!("{e}");
            ExitCode::FAILURE
        }
    }
}
