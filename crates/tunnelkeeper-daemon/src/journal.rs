//! State journal (V1). Every OS change the Daemon makes goes through
//! [`Journal`], which writes it down before (or, for a tun, right after) it
//! happens. A later Daemon start reverts whatever an earlier run left behind.
//!
//! Format (§C.arch): JSON lines. First line `{"journal":1}`, then
//! `{"id":N,"apply":<Applied>}` fsynced before the add and `{"done":N}` after
//! the revert, or after the add failed. Write-ahead order means a crash can
//! only leave an intent whose add never ran; reverting it is harmless because
//! removals are idempotent. The `done` after a failed add keeps a later start
//! from removing something the Daemon never applied (a user's own route).
//!
//! Only [`Applied`] records go in: no secrets (V5, V6).

use std::collections::BTreeMap;
use std::fs::{self, DirBuilder, File, OpenOptions};
use std::io::{self, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use tunnelkeeper_platform::{Address, Applied, DnsConfig, Platform, PlatformError, Route};

const VERSION: u32 = 1;

/// Default journal path per OS (§C.arch).
pub fn default_path() -> PathBuf {
    if cfg!(target_os = "macos") {
        PathBuf::from("/Library/Application Support/tunnelkeeper/state/journal")
    } else {
        PathBuf::from("/var/lib/tunnelkeeper/journal")
    }
}

/// Handle to one journalled change; pass it to [`Journal::remove`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Entry(u64);

#[derive(Debug)]
pub enum JournalError {
    Io(io::Error),
    Platform(PlatformError),
}

impl std::fmt::Display for JournalError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Io(e) => write!(f, "journal: {e}"),
            Self::Platform(e) => e.fmt(f),
        }
    }
}

impl std::error::Error for JournalError {}

impl From<io::Error> for JournalError {
    fn from(e: io::Error) -> Self {
        Self::Io(e)
    }
}

impl From<PlatformError> for JournalError {
    fn from(e: PlatformError) -> Self {
        Self::Platform(e)
    }
}

/// Outcome of reverting everything outstanding (at start or stop).
#[derive(Debug, Default)]
pub struct Cleanup {
    pub reverted: usize,
    /// Reverts that failed; they stay in the journal for the next start.
    pub kept: Vec<(Applied, PlatformError)>,
    /// Unreadable lines skipped while reading (a torn last line is not counted).
    pub skipped_lines: usize,
}

#[derive(Serialize, Deserialize)]
#[serde(untagged, deny_unknown_fields)]
enum Line {
    Header { journal: u32 },
    Apply { id: u64, apply: Applied },
    Done { done: u64 },
}

#[derive(Debug)]
pub struct Journal {
    path: PathBuf,
    file: File,
    next_id: u64,
    live: BTreeMap<u64, Applied>,
}

impl Journal {
    /// Open the journal at `path`, revert everything an earlier run left
    /// outstanding (newest first), and compact the file. The Daemon starts
    /// with zero Tunnels after this (V1).
    pub async fn open<P: Platform>(path: &Path, p: &P) -> io::Result<(Self, Cleanup)> {
        if let Some(dir) = path.parent() {
            DirBuilder::new().recursive(true).mode(0o700).create(dir)?;
        }
        let (live, next_id, skipped_lines) = match fs::read_to_string(path) {
            Ok(text) => read(&text),
            Err(e) if e.kind() == io::ErrorKind::NotFound => (BTreeMap::new(), 1, 0),
            Err(e) => return Err(e),
        };
        let file = compact(path, &live)?;
        let mut journal = Self {
            path: path.to_owned(),
            file,
            next_id,
            live,
        };
        let mut cleanup = journal.revert_all(p).await?;
        cleanup.skipped_lines = skipped_lines;
        Ok((journal, cleanup))
    }

    /// Revert everything outstanding, newest first, and compact (Daemon stop).
    pub async fn revert_all<P: Platform>(&mut self, p: &P) -> io::Result<Cleanup> {
        let mut cleanup = Cleanup::default();
        let ids: Vec<u64> = self.live.keys().rev().copied().collect();
        for id in ids {
            let applied = self.live[&id].clone();
            match p.revert(&applied).await {
                Ok(()) => {
                    self.live.remove(&id);
                    cleanup.reverted += 1;
                }
                Err(e) => {
                    tracing::warn!(?applied, error = %e, "revert failed; kept for next start");
                    cleanup.kept.push((applied, e));
                }
            }
        }
        self.file = compact(&self.path, &self.live)?;
        Ok(cleanup)
    }

    /// Revert one change and mark it done. A failed revert stays outstanding.
    pub async fn remove<P: Platform>(&mut self, p: &P, entry: Entry) -> Result<(), JournalError> {
        let Some(applied) = self.live.get(&entry.0) else {
            return Ok(());
        };
        p.revert(applied).await?;
        self.done(entry.0)
    }

    /// Changes applied and not yet reverted, oldest first.
    pub fn outstanding(&self) -> impl Iterator<Item = &Applied> {
        self.live.values()
    }

    /// Create a tun/utun. Journalled right after create: the name is not
    /// known before, and a tun dies with its fd, so a crash between the two
    /// leaves nothing behind.
    pub async fn create_tun<P: Platform>(
        &mut self,
        p: &P,
    ) -> Result<(String, Entry), JournalError> {
        let name = p.create_tun().await?;
        match self.intent(Applied::Tun { name: name.clone() }) {
            Ok(id) => Ok((name, Entry(id))),
            Err(e) => {
                let _ = p.destroy_tun(&name).await;
                Err(e.into())
            }
        }
    }

    pub async fn add_address<P: Platform>(
        &mut self,
        p: &P,
        address: &Address,
    ) -> Result<Entry, JournalError> {
        let id = self.intent(Applied::Address(address.clone()))?;
        self.settle(id, p.add_address(address).await)
    }

    pub async fn add_route<P: Platform>(
        &mut self,
        p: &P,
        route: &Route,
    ) -> Result<Entry, JournalError> {
        let id = self.intent(Applied::Route(route.clone()))?;
        self.settle(id, p.add_route(route).await)
    }

    pub async fn set_dns<P: Platform>(
        &mut self,
        p: &P,
        dns: &DnsConfig,
    ) -> Result<Entry, JournalError> {
        let id = self.intent(Applied::Dns {
            iface: dns.iface.clone(),
        })?;
        self.settle(id, p.set_dns(dns).await)
    }

    fn settle(&mut self, id: u64, added: Result<(), PlatformError>) -> Result<Entry, JournalError> {
        match added {
            Ok(()) => Ok(Entry(id)),
            Err(e) => {
                self.done(id)?;
                Err(e.into())
            }
        }
    }

    fn intent(&mut self, applied: Applied) -> io::Result<u64> {
        let id = self.next_id;
        self.append(&Line::Apply {
            id,
            apply: applied.clone(),
        })?;
        self.next_id += 1;
        self.live.insert(id, applied);
        Ok(id)
    }

    fn done(&mut self, id: u64) -> Result<(), JournalError> {
        self.append(&Line::Done { done: id })?;
        self.live.remove(&id);
        if self.live.is_empty() {
            self.file = compact(&self.path, &self.live)?;
        }
        Ok(())
    }

    fn append(&mut self, line: &Line) -> io::Result<()> {
        let mut buf = serde_json::to_vec(line).map_err(io::Error::other)?;
        buf.push(b'\n');
        self.file.write_all(&buf)?;
        self.file.sync_data()
    }
}

/// Parse journal text into outstanding changes, the next free id, and the
/// number of unreadable lines skipped. A last line with no newline is a torn
/// write of an intent whose add never ran: dropped without counting.
fn read(text: &str) -> (BTreeMap<u64, Applied>, u64, usize) {
    let mut live = BTreeMap::new();
    let mut max_id = 0;
    let mut skipped = 0;
    let complete = match text.rfind('\n') {
        Some(end) => &text[..end],
        None => "",
    };
    for (n, raw) in complete.lines().enumerate() {
        if raw.trim().is_empty() {
            continue;
        }
        match serde_json::from_str::<Line>(raw) {
            Ok(Line::Header { journal }) => {
                if journal != VERSION {
                    tracing::warn!(journal, "journal from another version; reading what parses");
                }
            }
            Ok(Line::Apply { id, apply }) => {
                max_id = max_id.max(id);
                live.insert(id, apply);
            }
            Ok(Line::Done { done }) => {
                live.remove(&done);
            }
            Err(e) => {
                tracing::warn!(line = n + 1, error = %e, "unreadable journal line skipped");
                skipped += 1;
            }
        }
    }
    (live, max_id + 1, skipped)
}

/// Atomically replace the journal with a header plus `live`, and return it
/// opened for appending.
fn compact(path: &Path, live: &BTreeMap<u64, Applied>) -> io::Result<File> {
    let tmp = path.with_extension("tmp");
    {
        let mut f = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(&tmp)?;
        let mut buf =
            serde_json::to_vec(&Line::Header { journal: VERSION }).map_err(io::Error::other)?;
        buf.push(b'\n');
        for (id, applied) in live {
            let line = Line::Apply {
                id: *id,
                apply: applied.clone(),
            };
            serde_json::to_writer(&mut buf, &line).map_err(io::Error::other)?;
            buf.push(b'\n');
        }
        f.write_all(&buf)?;
        f.sync_all()?;
    }
    fs::rename(&tmp, path)?;
    if let Some(dir) = path.parent() {
        File::open(dir)?.sync_all()?;
    }
    OpenOptions::new().append(true).open(path)
}
