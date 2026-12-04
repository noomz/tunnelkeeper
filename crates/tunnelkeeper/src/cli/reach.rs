//! Attaching to the Daemon, and what to tell the user when that fails
//! (I.cli: missing group → `usermod -aG`, macOS `dseditgroup`; socket unreachable → open
//! Tunnelkeeper.app).

use std::path::Path;
use std::process::ExitCode;

use tunnelkeeper_api::reach::{Os, hint, membership};
use tunnelkeeper_api::{Client, ClientError};

/// Exit code when the Daemon cannot be reached.
pub const UNREACHABLE: u8 = 3;

pub async fn attach(socket: &Path) -> Result<Client, ExitCode> {
    match Client::connect(socket, Vec::new()).await {
        Ok(c) => Ok(c),
        Err(e) => {
            report(socket, &e);
            Err(ExitCode::from(UNREACHABLE))
        }
    }
}

fn report(socket: &Path, e: &ClientError) {
    eprintln!("tunnelkeeper: {}: {e}", socket.display());
    let kind = match e {
        ClientError::Connect(io) => Some(io.kind()),
        _ => None,
    };
    if let Some(h) = hint(Os::current(), kind, membership) {
        eprintln!("{h}");
    }
}
