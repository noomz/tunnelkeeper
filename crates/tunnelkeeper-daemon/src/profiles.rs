//! Profile store (§C.profile, V17): one root-only dir, one `<name>.toml` per
//! Profile. Only the Daemon writes, after validation, atomically; root may
//! edit files directly and the watcher picks that up.
//!
//! The cache holds what Clients list (`{name, valid, protocol?}`) plus each
//! file's `rev` (hex SHA-256 of its bytes). Every write and every watcher
//! event ends in a full [`Locked::rescan`]: it diffs the dir against the cache
//! and publishes one `profiles_changed` for what differs. A rescan after the
//! Daemon's own write finds nothing new, so the watcher's echo is silent.
//!
//! A Client-supplied name is checked before it reaches a path. Only regular
//! files up to [`MAX_FILE`] count; symlinks, temp and editor files are
//! ignored. TOML text and its errors are never logged (V6).

use std::collections::BTreeMap;
use std::fs::{self, DirBuilder, File, OpenOptions};
use std::io::{self, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use sha2::{Digest, Sha256};
use tokio::sync::{Mutex, MutexGuard, mpsc};
use tunnelkeeper_api::error::{ApiError, ErrorCode};
use tunnelkeeper_api::wire::{ProfileMeta, Protocol};
use tunnelkeeper_profile::{Profile, validate, validate_name};

use crate::hub::Hub;

/// Biggest file listed. JSON escapes a control byte as 6 bytes, so even
/// the worst file of this size gives a `profile_get` reply under the 4 MiB
/// Daemon frame bound (B5).
pub const MAX_FILE: u64 = 512 << 10;

const EXT: &str = ".toml";

/// Store dir per OS (§C.profile).
pub fn default_dir() -> PathBuf {
    if cfg!(target_os = "macos") {
        PathBuf::from("/Library/Application Support/tunnelkeeper/profiles")
    } else {
        PathBuf::from("/etc/tunnelkeeper/profiles")
    }
}

/// A Profile whose listing or `rev` changed; `rev: None` = gone.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Changed {
    pub name: String,
    pub rev: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Listed {
    rev: String,
    valid: bool,
    protocol: Option<Protocol>,
}

pub struct Store {
    dir: PathBuf,
    hub: Arc<Hub>,
    cache: Mutex<BTreeMap<String, Listed>>,
}

/// The store, locked. Hold it across anything that must see the store
/// unchanged (`connect`, the live-Tunnel check of a delete). Lock order:
/// store, then Tunnels.
pub struct Locked<'a> {
    store: &'a Store,
    cache: MutexGuard<'a, BTreeMap<String, Listed>>,
}

impl Store {
    /// Creates the dir (0700) if needed, loads it and hands the listing to
    /// the hub for the first snapshot.
    pub fn open(dir: &Path, hub: Arc<Hub>) -> io::Result<Self> {
        DirBuilder::new().recursive(true).mode(0o700).create(dir)?;
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700))?;
        let cache = scan(dir)?;
        hub.set_profiles(metas(&cache));
        Ok(Self {
            dir: dir.to_path_buf(),
            hub,
            cache: Mutex::new(cache),
        })
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    pub async fn lock(&self) -> Locked<'_> {
        Locked {
            store: self,
            cache: self.cache.lock().await,
        }
    }

    /// `profile_validate`: every error, empty = valid. Touches nothing.
    pub fn validate(toml: &str) -> Vec<String> {
        match validate(toml) {
            Ok(_) => Vec::new(),
            Err(errs) => errs.iter().map(ToString::to_string).collect(),
        }
    }

    /// Watches the dir. Each filesystem event sends a unit on the channel;
    /// keep the watcher alive as long as the channel is read.
    pub fn watch(
        &self,
    ) -> notify::Result<(notify::RecommendedWatcher, mpsc::UnboundedReceiver<()>)> {
        use notify::Watcher;
        let (tx, rx) = mpsc::unbounded_channel();
        let mut watcher = notify::recommended_watcher(move |_: notify::Result<notify::Event>| {
            // Paths are not trusted (FSEvents reports /private/var for
            // /var); every event means "rescan".
            let _ = tx.send(());
        })?;
        watcher.watch(&self.dir, notify::RecursiveMode::NonRecursive)?;
        Ok((watcher, rx))
    }
}

impl Locked<'_> {
    pub fn list(&self) -> Vec<ProfileMeta> {
        metas(&self.cache)
    }

    /// `profile_get`: the file as stored and its `rev`, valid or not, so a
    /// broken file can be fetched and fixed.
    pub fn get(&self, name: &str) -> Result<(String, String), ApiError> {
        let bytes = self.read(name)?.ok_or_else(no_such)?;
        let rev = rev(&bytes);
        Ok((String::from_utf8_lossy(&bytes).into_owned(), rev))
    }

    /// For `connect`: the typed Profile and its `rev`.
    pub fn load(&self, name: &str) -> Result<(Profile, String), ApiError> {
        let bytes = self.read(name)?.ok_or_else(no_such)?;
        let rev = rev(&bytes);
        let text =
            std::str::from_utf8(&bytes).map_err(|_| invalid(vec!["file is not UTF-8".into()]))?;
        let profile = validate(text)
            .map_err(|errs| invalid(errs.iter().map(ToString::to_string).collect()))?;
        Ok((profile, rev))
    }

    /// `profile_put`: validate, check `base_rev` (absent = create only), write
    /// the Client's bytes as-is. Returns the new `rev` and what changed.
    pub fn put(
        &mut self,
        name: &str,
        toml: &str,
        base_rev: Option<&str>,
    ) -> Result<(String, Vec<Changed>), ApiError> {
        let mut errors = Vec::new();
        if let Err(e) = validate_name(name) {
            errors.push(e.to_string());
        }
        if let Err(errs) = validate(toml) {
            errors.extend(errs.iter().map(ToString::to_string));
        }
        if !errors.is_empty() {
            return Err(invalid(errors));
        }
        let current = self.read(name)?.map(|b| rev(&b));
        if current.as_deref() != base_rev {
            return Err(ApiError::new(ErrorCode::ProfileConflict));
        }
        self.write(name, toml.as_bytes()).map_err(store_error)?;
        let changed = self.rescan().map_err(store_error)?;
        Ok((rev(toml.as_bytes()), changed))
    }

    /// `profile_delete`. `busy`: a live Tunnel holds it (checked by the caller
    /// under this lock). `base_rev` absent = unconditional.
    pub fn delete(
        &mut self,
        name: &str,
        base_rev: Option<&str>,
        busy: bool,
    ) -> Result<Vec<Changed>, ApiError> {
        let current = self.read(name)?.map(|b| rev(&b)).ok_or_else(no_such)?;
        if base_rev.is_some_and(|b| b != current) {
            return Err(ApiError::new(ErrorCode::ProfileConflict));
        }
        if busy {
            return Err(ApiError::new(ErrorCode::ProfileBusy));
        }
        let dir = &self.store.dir;
        fs::remove_file(path(dir, name))
            .and_then(|()| File::open(dir)?.sync_all())
            .map_err(store_error)?;
        self.rescan().map_err(store_error)
    }

    /// Reads the dir again; publishes `profiles_changed` if anything differs.
    pub fn rescan(&mut self) -> io::Result<Vec<Changed>> {
        let fresh = scan(&self.store.dir)?;
        let mut changed = Vec::new();
        for (name, listed) in &fresh {
            if self.cache.get(name) != Some(listed) {
                changed.push(Changed {
                    name: name.clone(),
                    rev: Some(listed.rev.clone()),
                });
            }
        }
        for name in self.cache.keys().filter(|n| !fresh.contains_key(*n)) {
            changed.push(Changed {
                name: name.clone(),
                rev: None,
            });
        }
        if !changed.is_empty() {
            *self.cache = fresh;
            let names = changed.iter().map(|c| c.name.clone()).collect();
            self.store.hub.profiles_changed(metas(&self.cache), names);
        }
        Ok(changed)
    }

    /// The file's bytes; `None` when the name is no slug or no listable
    /// file has it.
    fn read(&self, name: &str) -> Result<Option<Vec<u8>>, ApiError> {
        if validate_name(name).is_err() {
            return Ok(None);
        }
        read_listable(&path(&self.store.dir, name)).map_err(store_error)
    }

    /// tmp (not a slug, so never listed) + fsync + rename + dir fsync.
    fn write(&self, name: &str, bytes: &[u8]) -> io::Result<()> {
        let dir = &self.store.dir;
        let tmp = dir.join(format!(".{name}{EXT}.tmp"));
        let result = (|| {
            let mut f = OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(true)
                .mode(0o600)
                .open(&tmp)?;
            f.set_permissions(fs::Permissions::from_mode(0o600))?;
            f.write_all(bytes)?;
            f.sync_all()?;
            fs::rename(&tmp, path(dir, name))?;
            File::open(dir)?.sync_all()
        })();
        if result.is_err() {
            let _ = fs::remove_file(&tmp);
        }
        result
    }
}

fn path(dir: &Path, name: &str) -> PathBuf {
    dir.join(format!("{name}{EXT}"))
}

pub fn rev(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// A regular file of at most [`MAX_FILE`] bytes, else `None`.
fn read_listable(path: &Path) -> io::Result<Option<Vec<u8>>> {
    let meta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e),
    };
    if !meta.is_file() || meta.len() > MAX_FILE {
        return Ok(None);
    }
    let bytes = match fs::read(path) {
        Ok(b) => b,
        // Removed between the two calls.
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e),
    };
    Ok((bytes.len() as u64 <= MAX_FILE).then_some(bytes))
}

fn scan(dir: &Path) -> io::Result<BTreeMap<String, Listed>> {
    let mut out = BTreeMap::new();
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let Some(name) = entry
            .file_name()
            .to_str()
            .and_then(|f| f.strip_suffix(EXT))
            .filter(|n| validate_name(n).is_ok())
            .map(str::to_owned)
        else {
            continue;
        };
        let bytes = match read_listable(&entry.path()) {
            Ok(Some(b)) => b,
            Ok(None) => continue,
            Err(e) => {
                tracing::warn!(profile = %name, error = %e, "profile unreadable; not listed");
                continue;
            }
        };
        let typed = std::str::from_utf8(&bytes).ok().map(validate);
        let listed = Listed {
            rev: rev(&bytes),
            valid: matches!(typed, Some(Ok(_))),
            protocol: match typed {
                Some(Ok(p)) => Some(wire_protocol(&p)),
                _ => None,
            },
        };
        out.insert(name, listed);
    }
    Ok(out)
}

fn metas(cache: &BTreeMap<String, Listed>) -> Vec<ProfileMeta> {
    cache
        .iter()
        .map(|(name, l)| ProfileMeta {
            name: name.clone(),
            valid: l.valid,
            protocol: l.protocol,
        })
        .collect()
}

pub fn wire_protocol(profile: &Profile) -> Protocol {
    use tunnelkeeper_profile::Protocol as P;
    match profile.protocol() {
        P::Ipsec => Protocol::Ipsec,
        P::Openvpn => Protocol::Openvpn,
        P::Globalprotect => Protocol::Globalprotect,
        P::FortiSsl => Protocol::FortiSsl,
    }
}

fn no_such() -> ApiError {
    ApiError::new(ErrorCode::NoSuchProfile)
}

fn invalid(errors: Vec<String>) -> ApiError {
    let mut e = ApiError::new(ErrorCode::ProfileInvalid);
    e.errors = errors;
    e
}

/// Disk trouble (full, read-only): `store_failed {detail}`, I/O kind only.
fn store_error(e: io::Error) -> ApiError {
    tracing::warn!(error = %e, "profile store I/O failed");
    let mut err = ApiError::new(ErrorCode::StoreFailed);
    err.detail = Some(format!("profile store: {}", e.kind()));
    err
}
