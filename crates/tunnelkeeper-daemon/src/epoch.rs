//! Daemon epoch (§C.api). A counter in the state dir, bumped once per start
//! before the socket is bound, so Tunnel and prompt ids never repeat across
//! Daemon runs (V26). File `epoch`: decimal + newline, 0600, replaced
//! atomically. A file that cannot be read back is an error, never a reset.

use std::fs::{self, DirBuilder, File, OpenOptions};
use std::io::{self, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

pub const FILE: &str = "epoch";

/// State dir per OS (§C.arch); the journal lives there too.
pub fn default_state_dir() -> PathBuf {
    match crate::journal::default_path().parent() {
        Some(dir) => dir.to_path_buf(),
        None => PathBuf::from("/var/lib/tunnelkeeper"),
    }
}

#[derive(Debug)]
pub enum EpochError {
    Io(io::Error),
    /// The file holds something other than one decimal number. Refuse to
    /// start: guessing could repeat an epoch.
    Corrupt(PathBuf),
}

impl std::fmt::Display for EpochError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Io(e) => write!(f, "epoch: {e}"),
            Self::Corrupt(p) => write!(f, "epoch: {} is corrupt; refusing to start", p.display()),
        }
    }
}

impl std::error::Error for EpochError {}

impl From<io::Error> for EpochError {
    fn from(e: io::Error) -> Self {
        Self::Io(e)
    }
}

/// Reads the last epoch (none = 0), writes and returns the next one.
pub fn bump(state_dir: &Path) -> Result<u64, EpochError> {
    let path = state_dir.join(FILE);
    let prev = match fs::read_to_string(&path) {
        Ok(text) => parse(&text).ok_or_else(|| EpochError::Corrupt(path.clone()))?,
        Err(e) if e.kind() == io::ErrorKind::NotFound => 0,
        Err(e) => return Err(e.into()),
    };
    let next = prev
        .checked_add(1)
        .ok_or_else(|| EpochError::Corrupt(path.clone()))?;
    DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(state_dir)?;
    let tmp = state_dir.join(format!("{FILE}.tmp"));
    {
        let mut f = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(&tmp)?;
        writeln!(f, "{next}")?;
        f.sync_all()?;
    }
    fs::rename(&tmp, &path)?;
    File::open(state_dir)?.sync_all()?;
    Ok(next)
}

fn parse(text: &str) -> Option<u64> {
    let digits = text.strip_suffix('\n')?;
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    digits.parse().ok()
}
