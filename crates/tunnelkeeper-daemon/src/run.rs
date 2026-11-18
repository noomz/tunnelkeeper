//! `daemon run`: bump the epoch, bind the socket, serve (§C.arch, §C.api).
//! Journal revert on start joins once a real Platform exists (T18, T19).

use std::path::PathBuf;
use std::sync::Arc;

use nix::unistd::Group;

use crate::epoch::{self, EpochError};
use crate::hub::Hub;
use crate::interim::Interim;
use crate::server::{self, Limits};

pub struct Config {
    pub state_dir: PathBuf,
    pub socket: PathBuf,
    pub group: String,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            state_dir: epoch::default_state_dir(),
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
    Io(std::io::Error),
}

impl std::fmt::Display for RunError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Epoch(e) => e.fmt(f),
            Self::NoGroup(g) => write!(f, "group {g:?} does not exist; the package creates it"),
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
    let listener = server::bind(&config.socket, gid).map_err(RunError::Io)?;
    tracing::info!(epoch, socket = %config.socket.display(), "listening");
    let hub = Arc::new(Hub::new(epoch));
    server::serve(listener, hub, Arc::new(Interim), Limits::default()).await;
    Ok(())
}
