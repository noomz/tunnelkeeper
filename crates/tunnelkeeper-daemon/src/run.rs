//! `daemon run`: bump the epoch, revert what an earlier run left applied,
//! load the Profile store and watch it, bind the socket, run Tunnels on the
//! real Platform with the Engine adapters, serve until SIGTERM or SIGINT,
//! then tear every Tunnel down (§C.arch, §C.api, §C.profile, V38).

use std::future::Future;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use nix::unistd::Group;
use tokio::net::UnixListener;
use tokio::signal::unix::{SignalKind, signal};
use tokio::sync::mpsc;
use tunnelkeeper_platform::Platform;

use crate::backoff::Jitter;
use crate::charon::{self, Charon};
use crate::daemon::Daemon;
use crate::engine::{EngineSet, Engines};
use crate::epoch::{self, EpochError};
use crate::hub::Hub;
use crate::journal::Journal;
use crate::launcher::Launcher;
use crate::openconnect::{self, Openconnect};
use crate::openvpn::{self, Openvpn2};
use crate::profiles::{self, Store};
use crate::server::{self, Handler, Limits};
use crate::tunnels::{Shutdown, Tunnels};

/// Bound on the disconnect loop plus the wait for Engine exits at stop. An
/// Engine stop is SIGTERM, 5 s grace, SIGKILL, ≤ 1 s drain. The final lock
/// and journal revert run after it, unbounded on purpose: they must always
/// be tried. Engines still running past it die with the Daemon, SIGKILLed by
/// kill_on_drop. The whole stop must end before launchd's exit timeout.
pub const SHUTDOWN_DEADLINE: Duration = Duration::from_secs(10);

pub struct Config {
    pub state_dir: PathBuf,
    pub profiles: PathBuf,
    pub socket: PathBuf,
    pub group: String,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            state_dir: epoch::default_state_dir(),
            profiles: profiles::default_dir(),
            socket: PathBuf::from(server::SOCKET_PATH),
            group: server::GROUP.to_string(),
        }
    }
}

#[derive(Debug)]
pub enum RunError {
    Epoch(EpochError),
    /// The socket group does not exist.
    NoGroup(String),
    /// The state journal could not be read or written.
    Journal(std::io::Error),
    Profiles(std::io::Error),
    Watch(notify::Error),
    Io(std::io::Error),
    /// The SIGTERM / SIGINT handlers could not be installed.
    Signal(std::io::Error),
    /// Stop: this many journal entries could not be reverted; the next
    /// start tries again.
    Kept(usize),
    /// Stop: Engine processes still ran at the deadline (V38 miss); they
    /// die with the Daemon, SIGKILLed.
    NotDrained,
}

impl std::fmt::Display for RunError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Epoch(e) => e.fmt(f),
            Self::NoGroup(g) => write!(f, "group {g:?} does not exist and could not be created"),
            Self::Journal(e) => write!(f, "state journal: {e}"),
            Self::Profiles(e) => write!(f, "profile store: {e}"),
            Self::Watch(e) => write!(f, "profile store watch: {e}"),
            Self::Io(e) => write!(f, "socket: {e}"),
            Self::Signal(e) => write!(f, "signal handler: {e}"),
            Self::NotDrained => write!(f, "stop: Engines still running at the deadline"),
            Self::Kept(n) => write!(
                f,
                "stop: {n} journal entries not reverted; kept for next start"
            ),
        }
    }
}

impl std::error::Error for RunError {}

/// Runs until SIGTERM or SIGINT, then tears every Tunnel down (V38).
/// Errors during start, and at stop when the journal kept entries or
/// Engines still ran at the deadline.
pub async fn run(config: Config) -> Result<(), RunError> {
    // First, so a signal during start waits for the select in `serve`
    // instead of killing the Daemon by default action.
    let mut term = signal(SignalKind::terminate()).map_err(RunError::Signal)?;
    let mut int = signal(SignalKind::interrupt()).map_err(RunError::Signal)?;
    let stop = async move {
        tokio::select! {
            _ = term.recv() => "SIGTERM",
            _ = int.recv() => "SIGINT",
        }
    };
    // macOS: nothing else creates the group (B29); a failure ends in NoGroup below.
    #[cfg(target_os = "macos")]
    if let Err(e) = crate::group::ensure(&config.group) {
        tracing::error!(group = %config.group, "socket group: {e}");
    }
    let gid = match Group::from_name(&config.group) {
        Ok(Some(g)) => g.gid.as_raw(),
        Ok(None) => return Err(RunError::NoGroup(config.group)),
        Err(e) => return Err(RunError::Io(e.into())),
    };
    let epoch = epoch::bump(&config.state_dir).map_err(RunError::Epoch)?;
    #[cfg(target_os = "macos")]
    let platform = tunnelkeeper_platform::MacOs::new();
    #[cfg(target_os = "linux")]
    let platform = tunnelkeeper_platform::Linux::new(&config.state_dir);
    let journal = revert_leftovers(&config.state_dir, &platform).await?;
    serve(config, platform, journal, epoch, gid, stop).await
}

async fn serve<P: Platform>(
    config: Config,
    platform: P,
    journal: Journal,
    epoch: u64,
    gid: u32,
    stop: impl Future<Output = &'static str>,
) -> Result<(), RunError> {
    let hub = Arc::new(Hub::new(epoch));
    // Loaded before the socket exists, so the first snapshot lists them.
    let store = Arc::new(Store::open(&config.profiles, hub.clone()).map_err(RunError::Profiles)?);
    let (_watcher, events) = store.watch().map_err(RunError::Watch)?;
    // Creates the runtime dir the Engines' files live in.
    let listener = server::bind(&config.socket, gid).map_err(RunError::Io)?;
    let runtime_dir = config
        .socket
        .parent()
        .unwrap_or(Path::new("/var/run/tunnelkeeper"))
        .to_owned();
    let launcher = Arc::new(Launcher::for_this_process(&runtime_dir));
    let (reports_tx, reports) = mpsc::unbounded_channel();
    let charon = Charon::spawn(
        launcher.clone(),
        charon::Config::new(&runtime_dir),
        reports_tx.clone(),
    );
    let openvpn = Openvpn2::spawn(
        launcher.clone(),
        openvpn::Config::new(&runtime_dir),
        reports_tx.clone(),
    );
    let openconnect = Openconnect::spawn(launcher, openconnect::Config::new(), reports_tx);
    let mut jitter = Jitter::new(seed());
    let tunnels = Tunnels::new(
        platform,
        EngineSet::new(charon, openvpn, openconnect),
        hub.clone(),
        journal,
        move || jitter.sample(),
    )
    .await;
    tokio::spawn(tunnels.clone().run(reports));
    let daemon = Arc::new(Daemon::new(store, tunnels.clone()));
    tracing::info!(epoch, socket = %config.socket.display(), "listening");
    let follower = daemon.clone();
    tokio::spawn(async move { follower.follow(events).await });
    let done = serve_until_stopped(
        listener,
        hub,
        daemon,
        Limits::default(),
        &tunnels,
        stop,
        SHUTDOWN_DEADLINE,
    )
    .await;
    if !done.left.is_empty() {
        let left: Vec<&str> = done.left.iter().map(|id| id.0.as_str()).collect();
        tracing::warn!(
            ?left,
            "teardown unfinished at the deadline; journal reverted them"
        );
    }
    let failed = match done.cleanup {
        Err(e) => Some(RunError::Journal(e)),
        Ok(cleanup) => {
            tracing::info!(
                reverted = cleanup.reverted,
                kept = cleanup.kept.len(),
                drained = done.drained,
                "stopped"
            );
            (!cleanup.kept.is_empty()).then_some(RunError::Kept(cleanup.kept.len()))
        }
    };
    match (failed, done.drained) {
        (None, true) => Ok(()),
        (None, false) => Err(RunError::NotDrained),
        (Some(e), drained) => {
            if !drained {
                tracing::error!("{}", RunError::NotDrained);
            }
            Err(e)
        }
    }
}

/// Serves Clients until `stop`, then tears every Tunnel down while still
/// serving them (events, `daemon_stopping` for a new `connect`). The
/// listener closes only once `shutdown` has returned, its final journal
/// revert included: a refused connect means teardown has ended (CLI
/// `uninstall` waits for that before the bundle goes).
pub async fn serve_until_stopped<P: Platform, E: Engines, H: Handler>(
    listener: UnixListener,
    hub: Arc<Hub>,
    handler: Arc<H>,
    limits: Limits,
    tunnels: &Tunnels<P, E>,
    stop: impl Future<Output = &'static str>,
    deadline: Duration,
) -> Shutdown {
    let serving = server::serve(listener, hub, handler, limits);
    tokio::pin!(serving);
    let mut served = false;
    tokio::select! {
        () = &mut serving => {
            served = true;
            tracing::error!("accept loop ended; stopping");
        }
        signal = stop => tracing::info!(signal, "stopping"),
    }
    let shutdown = tunnels.shutdown(deadline);
    tokio::pin!(shutdown);
    tokio::select! {
        done = &mut shutdown => done,
        () = &mut serving, if !served => {
            tracing::error!("accept loop ended during teardown");
            shutdown.await
        }
    }
}

/// Backoff jitter seed: not secret, only different per start.
fn seed() -> u64 {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0);
    nanos ^ u64::from(std::process::id())
}

/// V1: nothing an earlier run applied survives this start. A failed revert
/// stays in the journal and is tried again next start.
async fn revert_leftovers<P: tunnelkeeper_platform::Platform>(
    state_dir: &std::path::Path,
    platform: &P,
) -> Result<crate::journal::Journal, RunError> {
    let (journal, cleanup) = crate::journal::Journal::open(&state_dir.join("journal"), platform)
        .await
        .map_err(RunError::Journal)?;
    tracing::info!(
        reverted = cleanup.reverted,
        kept = cleanup.kept.len(),
        skipped_lines = cleanup.skipped_lines,
        "state journal: earlier run reverted"
    );
    for (applied, e) in &cleanup.kept {
        tracing::warn!(?applied, error = %e, "revert failed; kept for next start");
    }
    Ok(journal)
}
