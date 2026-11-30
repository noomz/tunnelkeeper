//! `daemon run`: bump the epoch, load the Profile store and watch it, bind
//! the socket, serve (§C.arch, §C.api, §C.profile). Tunnels and the journal
//! revert on start join once a real Platform exists (T18, T19).

use std::path::PathBuf;
use std::sync::Arc;

use nix::unistd::Group;

use crate::daemon::{Daemon, NoTunnels};
use crate::epoch::{self, EpochError};
use crate::hub::Hub;
use crate::profiles::{self, Store};
use crate::server::{self, Limits};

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
    Profiles(std::io::Error),
    Watch(notify::Error),
    Io(std::io::Error),
}

impl std::fmt::Display for RunError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Epoch(e) => e.fmt(f),
            Self::NoGroup(g) => write!(f, "group {g:?} does not exist; the package creates it"),
            Self::Profiles(e) => write!(f, "profile store: {e}"),
            Self::Watch(e) => write!(f, "profile store watch: {e}"),
            Self::Io(e) => write!(f, "socket: {e}"),
        }
    }
}

impl std::error::Error for RunError {}

/// Runs until the process is killed. Errors only during start.
pub async fn run(config: Config) -> Result<(), RunError> {
    let gid = match Group::from_name(&config.group) {
        Ok(Some(g)) => g.gid.as_raw(),
        Ok(None) => return Err(RunError::NoGroup(config.group)),
        Err(e) => return Err(RunError::Io(e.into())),
    };
    let epoch = epoch::bump(&config.state_dir).map_err(RunError::Epoch)?;
    let hub = Arc::new(Hub::new(epoch));
    // Loaded before the socket exists, so the first snapshot lists them.
    let store = Arc::new(Store::open(&config.profiles, hub.clone()).map_err(RunError::Profiles)?);
    let (_watcher, events) = store.watch().map_err(RunError::Watch)?;
    let daemon = Arc::new(Daemon::new(store, Arc::new(NoTunnels)));
    let listener = server::bind(&config.socket, gid).map_err(RunError::Io)?;
    tracing::info!(epoch, socket = %config.socket.display(), "listening");
    let follower = daemon.clone();
    tokio::spawn(async move { follower.follow(events).await });
    server::serve(listener, hub, daemon, Limits::default()).await;
    Ok(())
}
