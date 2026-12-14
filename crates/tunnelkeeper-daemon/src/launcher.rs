//! Engine launcher (§C.arch T22, V12, V34): find a bundled Engine next to our
//! own executable, check it, run it as a child, report how it ended.
//!
//! - Only a [`Verified`] spawns, and only [`Launcher::verify`] makes one.
//! - macOS: the Helper is copied into a root-only dir, the copy is checked
//!   (strict signature, identifier, leaf certificate = ours) and the copy runs.
//! - Linux: file + every ancestor root-owned, not group/other-writable; sha256
//!   too when the build embeds Engine hashes (`TUNNELKEEPER_ENGINE_SHA256`).
//! - The exit report comes after stdout + stderr reach EOF, so an adapter has
//!   every line before it classifies the exit.
//! - An Engine may run as another user ([`RunAs`], openconnect login, T25):
//!   on macOS its checked copy then lives in a dir that user can reach
//!   (`<runtime>-user`, root 0711, file 0555) but not list or write.
//! - Prompts without a newline (openconnect) arrive as partial lines after
//!   [`Spawn::prompt_quiet`] of silence.

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::fmt;
use std::io;
use std::os::fd::{OwnedFd, RawFd};
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::os::unix::process::ExitStatusExt;
use std::path::{Path, PathBuf};
use std::process::{ExitStatus, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use sha2::{Digest, Sha256};
use tokio::io::{AsyncRead, AsyncReadExt};
use tokio::process::{Child, ChildStdin};
use tokio::sync::{mpsc, watch};
use tunnelkeeper_api::wire::Engine;

/// SIGTERM, then this long before SIGKILL.
pub const STOP_GRACE: Duration = Duration::from_secs(5);
/// After the process exits, how long its output may take to reach EOF (a
/// grandchild holding the pipe open must not stall the report).
const DRAIN: Duration = Duration::from_secs(1);
/// How often a refused stop signal (`SIGTERM` or `SIGKILL`) is retried.
const STOP_RETRY: Duration = Duration::from_millis(100);
/// Longest line logged; the rest is cut.
const LOG_LINE_MAX: usize = 4096;
/// Hashes the release build embeds (§C.pkg Engine trust).
#[cfg_attr(target_os = "macos", allow(dead_code))]
const EMBEDDED_SHA256: Option<&str> = option_env!("TUNNELKEEPER_ENGINE_SHA256");

/// File name of an Engine in the bundle; also the `<name>` in its signing
/// identifier and log target.
pub fn file_name(engine: Engine) -> &'static str {
    match engine {
        Engine::Openvpn2 => "openvpn",
        Engine::Openconnect => "openconnect",
        Engine::Charon => "charon",
    }
}

/// `space.noomz.tunnelkeeper.engine.<name>` (§C.pkg, frozen).
pub fn identifier(engine: Engine) -> String {
    format!("space.noomz.tunnelkeeper.engine.{}", file_name(engine))
}

/// Where the bundle keeps Engines, from our own canonical executable path:
/// macOS `Contents/MacOS/tunnelkeeper` → `Contents/Helpers`; Linux
/// `/usr/bin/tunnelkeeper` → `/usr/libexec/tunnelkeeper`.
pub fn helpers_dir(exe: &Path) -> Option<PathBuf> {
    let prefix = exe.parent()?.parent()?;
    Some(if cfg!(target_os = "macos") {
        prefix.join("Helpers")
    } else {
        prefix.join("libexec/tunnelkeeper")
    })
}

/// Why an Engine was not run.
#[derive(Debug)]
pub enum Refused {
    /// No helpers dir could be derived from our own executable.
    NoBundle,
    Missing(PathBuf, io::Error),
    NotRegularFile(PathBuf),
    NotExecutable(PathBuf),
    NotRootOwned(PathBuf),
    /// Group or others may write it.
    Writable(PathBuf),
    /// Embedded hashes malformed: every Engine refused.
    BadEmbeddedHashes,
    /// The build embeds hashes but none for this Engine.
    NoHash,
    HashMismatch,
    /// The Daemon has no signing certificate (unsigned or ad-hoc build).
    NoOwnSigner,
    Signature(String),
    Identifier(Option<String>),
    /// Signed by another certificate than the Daemon.
    Leaf,
    /// The private copy dir is not ours alone.
    CopyDir(PathBuf),
    Copy(io::Error),
}

impl fmt::Display for Refused {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NoBundle => write!(f, "no Engine dir next to own executable"),
            Self::Missing(p, e) => write!(f, "{}: {e}", p.display()),
            Self::NotRegularFile(p) => write!(f, "{}: not a regular file", p.display()),
            Self::NotExecutable(p) => write!(f, "{}: not executable", p.display()),
            Self::NotRootOwned(p) => write!(f, "{}: not owned by root", p.display()),
            Self::Writable(p) => write!(f, "{}: writable by group or others", p.display()),
            Self::BadEmbeddedHashes => write!(f, "embedded Engine hashes malformed"),
            Self::NoHash => write!(f, "no embedded hash for this Engine"),
            Self::HashMismatch => write!(f, "sha256 differs from embedded hash"),
            Self::NoOwnSigner => write!(f, "Daemon has no signing certificate"),
            Self::Signature(e) => write!(f, "signature invalid: {e}"),
            Self::Identifier(id) => write!(f, "wrong signing identifier {id:?}"),
            Self::Leaf => write!(f, "signed by another certificate than the Daemon"),
            Self::CopyDir(p) => write!(f, "{}: copy dir not private to us", p.display()),
            Self::Copy(e) => write!(f, "copy: {e}"),
        }
    }
}

impl std::error::Error for Refused {}

/// Embedded Engine hashes: `<name>:<hex>` joined by `,`.
pub type Sums = BTreeMap<String, [u8; 32]>;

pub fn parse_sums(s: &str) -> Result<Sums, Refused> {
    let mut sums = Sums::new();
    for item in s.split(',').map(str::trim).filter(|i| !i.is_empty()) {
        let (name, hex) = item.split_once(':').ok_or(Refused::BadEmbeddedHashes)?;
        let known = [Engine::Openvpn2, Engine::Openconnect, Engine::Charon]
            .into_iter()
            .any(|e| file_name(e) == name);
        let digest = decode_hex(hex.trim()).ok_or(Refused::BadEmbeddedHashes)?;
        if !known || sums.insert(name.to_owned(), digest).is_some() {
            return Err(Refused::BadEmbeddedHashes);
        }
    }
    if sums.is_empty() {
        return Err(Refused::BadEmbeddedHashes);
    }
    Ok(sums)
}

fn decode_hex(hex: &str) -> Option<[u8; 32]> {
    if hex.len() != 64 || !hex.is_ascii() {
        return None;
    }
    let mut out = [0u8; 32];
    for (i, byte) in out.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).ok()?;
    }
    Some(out)
}

/// What an Engine must satisfy (V12).
#[derive(Debug)]
pub enum Trust {
    /// macOS: strict signature, identifier, leaf DER equal to the Daemon's.
    /// `None`: the Daemon has no certificate → every Engine refused.
    #[cfg(target_os = "macos")]
    Signer { leaf: Option<Vec<u8>> },
    /// Root-owned chain; plus sha256 when `sums` is set. `Err` = malformed
    /// embedded hashes → every Engine refused.
    Owned { sums: Option<Result<Sums, ()>> },
}

impl Trust {
    /// This process's rule: macOS from its own signature, Linux from the
    /// embedded hashes.
    pub fn for_this_process() -> Self {
        #[cfg(target_os = "macos")]
        {
            let leaf = match tunnelkeeper_platform::codesign::own_signer() {
                Ok(signer) => signer.leaf,
                Err(e) => {
                    tracing::warn!(error = %e, "own signature unreadable: every Engine refused");
                    None
                }
            };
            Self::Signer { leaf }
        }
        #[cfg(not(target_os = "macos"))]
        Self::Owned {
            sums: EMBEDDED_SHA256.map(|s| parse_sums(s).map_err(|_| ())),
        }
    }
}

/// Finds and checks Engines. One per Daemon.
#[derive(Debug)]
pub struct Launcher {
    helpers: Option<PathBuf>,
    trust: Trust,
    /// macOS: root-only dir the checked copies run from.
    #[cfg_attr(not(target_os = "macos"), allow(dead_code))]
    copies: PathBuf,
    /// macOS: copies an unprivileged Engine runs from (root 0711, file 0555).
    #[cfg_attr(not(target_os = "macos"), allow(dead_code))]
    user_copies: PathBuf,
}

static COPY_SEQ: AtomicU64 = AtomicU64::new(0);

impl Launcher {
    /// `runtime_dir` = `/var/run/tunnelkeeper` (§C.arch); copies go to
    /// `engines/` inside it, copies run as another user to the sibling
    /// `<runtime_dir>-user` (the runtime dir is closed to nobody).
    pub fn new(helpers: Option<PathBuf>, trust: Trust, runtime_dir: &Path) -> Self {
        let mut user = runtime_dir.as_os_str().to_owned();
        user.push("-user");
        Self {
            helpers,
            trust,
            copies: runtime_dir.join("engines"),
            user_copies: user.into(),
        }
    }

    /// The Launcher for the running Daemon: Engines next to its canonical
    /// executable, never from PATH.
    pub fn for_this_process(runtime_dir: &Path) -> Self {
        let helpers = std::env::current_exe()
            .and_then(std::fs::canonicalize)
            .ok()
            .and_then(|exe| helpers_dir(&exe));
        let launcher = Self::new(helpers, Trust::for_this_process(), runtime_dir);
        launcher.clear_copies();
        launcher
    }

    /// Copies an earlier Daemon left (its Engines died with it). Call before
    /// any Engine of this Daemon runs.
    pub fn clear_copies(&self) {
        for dir in [&self.copies, &self.user_copies] {
            let Ok(entries) = std::fs::read_dir(dir) else {
                continue;
            };
            for entry in entries.flatten() {
                let _ = std::fs::remove_file(entry.path());
            }
        }
    }

    /// Check `engine` per V12. The result is the only way to spawn it.
    pub fn verify(&self, engine: Engine) -> Result<Verified, Refused> {
        self.verify_for(engine, Copies::Private)
    }

    /// [`Launcher::verify`] for an Engine that will run as [`RunAs`]: on
    /// macOS its copy goes where that user can exec it.
    pub fn verify_unprivileged(&self, engine: Engine) -> Result<Verified, Refused> {
        self.verify_for(engine, Copies::User)
    }

    #[cfg_attr(not(target_os = "macos"), allow(unused_variables))]
    fn verify_for(&self, engine: Engine, copies: Copies) -> Result<Verified, Refused> {
        let helpers = self.helpers.as_ref().ok_or(Refused::NoBundle)?;
        let path = helpers.join(file_name(engine));
        let result = match &self.trust {
            #[cfg(target_os = "macos")]
            Trust::Signer { leaf } => {
                let leaf = leaf.as_deref().ok_or(Refused::NoOwnSigner)?;
                let copy = self.copy(&path, engine, copies)?;
                match check_signed(&copy, &identifier(engine), leaf) {
                    Ok(()) => Ok(Verified {
                        engine,
                        path: copy,
                        temporary: true,
                    }),
                    Err(e) => {
                        let _ = std::fs::remove_file(&copy);
                        Err(e)
                    }
                }
            }
            Trust::Owned { sums } => {
                check_owned(&path, engine, sums.as_ref()).map(|real| Verified {
                    engine,
                    path: real,
                    temporary: false,
                })
            }
        };
        if let Err(e) = &result {
            tracing::warn!(engine = file_name(engine), error = %e, "Engine refused (V12)");
        }
        result
    }

    /// A fresh copy in the private dir: nobody but us can swap it between
    /// check and exec. One file per spawn; never overwritten while it runs.
    #[cfg_attr(not(target_os = "macos"), allow(dead_code))]
    fn copy(&self, from: &Path, engine: Engine, copies: Copies) -> Result<PathBuf, Refused> {
        let dir = match copies {
            Copies::Private => &self.copies,
            Copies::User => &self.user_copies,
        };
        ensure_copy_dir(dir, copies)?;
        let n = COPY_SEQ.fetch_add(1, Ordering::Relaxed);
        let to = dir.join(format!("{}.{}.{n}", file_name(engine), std::process::id()));
        let mut src = std::fs::File::open(from).map_err(|e| Refused::Missing(from.into(), e))?;
        let mut dst = {
            use std::os::unix::fs::OpenOptionsExt;
            std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o700)
                .open(&to)
                .map_err(Refused::Copy)?
        };
        // Read + exec for the unprivileged user; written by nobody but us.
        let mode = match copies {
            Copies::Private => None,
            Copies::User => Some(0o555),
        };
        let done = io::copy(&mut src, &mut dst)
            .and_then(|_| dst.sync_all())
            .and_then(|()| match mode {
                Some(m) => dst.set_permissions(std::fs::Permissions::from_mode(m)),
                None => Ok(()),
            });
        if let Err(e) = done {
            let _ = std::fs::remove_file(&to);
            return Err(Refused::Copy(e));
        }
        Ok(to)
    }
}

/// Which copy dir an Engine runs from (macOS).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Copies {
    /// Root only: 0700.
    Private,
    /// Others may exec a file whose name they know, not list or write: 0711.
    User,
}

/// `dir` exists (made if missing), is a real dir owned by our euid, and its
/// group/other bits are exactly none (`Private`) or exec only (`User`).
fn ensure_copy_dir(dir: &Path, copies: Copies) -> Result<(), Refused> {
    use std::os::unix::fs::DirBuilderExt;
    let (mode, others) = match copies {
        Copies::Private => (0o700, 0),
        Copies::User => (0o711, 0o011),
    };
    match std::fs::DirBuilder::new().mode(mode).create(dir) {
        // The umask may have cut the exec bits.
        Ok(()) => std::fs::set_permissions(dir, std::fs::Permissions::from_mode(mode))
            .map_err(Refused::Copy)?,
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
        Err(e) => return Err(Refused::Copy(e)),
    }
    let meta = std::fs::symlink_metadata(dir).map_err(Refused::Copy)?;
    let ours = meta.is_dir()
        && meta.uid() == nix::unistd::geteuid().as_raw()
        && meta.mode() & 0o077 == others;
    if ours {
        Ok(())
    } else {
        Err(Refused::CopyDir(dir.into()))
    }
}

/// Strict signature, then identifier and leaf certificate (macOS, V12).
#[cfg(target_os = "macos")]
pub fn check_signed(path: &Path, identifier: &str, own_leaf: &[u8]) -> Result<(), Refused> {
    let signer = tunnelkeeper_platform::codesign::verified_signer(path)
        .map_err(|e| Refused::Signature(e.to_string()))?;
    if signer.identifier.as_deref() != Some(identifier) {
        return Err(Refused::Identifier(signer.identifier));
    }
    if signer.leaf.as_deref() != Some(own_leaf) {
        return Err(Refused::Leaf);
    }
    Ok(())
}

/// The file and every ancestor of its real path are root-owned and not
/// group/other-writable; the file is a regular executable (Linux, V12).
/// Returns the real path: only root could swap anything on it.
pub fn check_owned_chain(path: &Path) -> Result<PathBuf, Refused> {
    let real = std::fs::canonicalize(path).map_err(|e| Refused::Missing(path.into(), e))?;
    let meta = std::fs::metadata(&real).map_err(|e| Refused::Missing(real.clone(), e))?;
    if !meta.is_file() {
        return Err(Refused::NotRegularFile(real));
    }
    if meta.mode() & 0o111 == 0 {
        return Err(Refused::NotExecutable(real));
    }
    for p in real.ancestors() {
        let meta = std::fs::metadata(p).map_err(|e| Refused::Missing(p.into(), e))?;
        if meta.uid() != 0 {
            return Err(Refused::NotRootOwned(p.into()));
        }
        if meta.mode() & 0o022 != 0 {
            return Err(Refused::Writable(p.into()));
        }
    }
    Ok(real)
}

/// Linux rule (V12): malformed embedded hashes refuse first, then the
/// root-owned chain, then the sha256 when the build embeds hashes.
pub fn check_owned(
    path: &Path,
    engine: Engine,
    sums: Option<&Result<Sums, ()>>,
) -> Result<PathBuf, Refused> {
    let sums = match sums {
        None => None,
        Some(Err(())) => return Err(Refused::BadEmbeddedHashes),
        Some(Ok(sums)) => Some(sums),
    };
    let real = check_owned_chain(path)?;
    if let Some(sums) = sums {
        let want = sums.get(file_name(engine)).ok_or(Refused::NoHash)?;
        check_sha256(&real, want)?;
    }
    Ok(real)
}

fn check_sha256(path: &Path, want: &[u8; 32]) -> Result<(), Refused> {
    let mut file = std::fs::File::open(path).map_err(|e| Refused::Missing(path.into(), e))?;
    let mut hasher = Sha256::new();
    io::copy(&mut file, &mut hasher).map_err(|e| Refused::Missing(path.into(), e))?;
    if hasher.finalize().as_slice() == want {
        Ok(())
    } else {
        Err(Refused::HashMismatch)
    }
}

/// Redacts an Engine output line before it is logged (V6, V7). One charon
/// serves many Tunnels, so it covers all their secrets.
pub type Redact = Arc<dyn Fn(&str) -> String + Send + Sync>;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Stream {
    Stdout,
    Stderr,
}

/// A raw output line for the adapter to parse (not logged as is).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Line {
    pub stream: Stream,
    pub text: String,
    /// No newline yet, then [`Spawn::prompt_quiet`] of silence: a prompt
    /// waiting on stdin. Its bytes are not repeated in the next line.
    pub partial: bool,
}

/// The user an Engine runs as: setgid, setgroups (none), setuid before exec.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RunAs {
    pub uid: u32,
    pub gid: u32,
}

impl RunAs {
    /// `nobody` with its primary group (`nogroup` on Debian, `nobody` on
    /// Arch and macOS), as openvpn's `--group` (T24).
    pub fn nobody() -> Option<Self> {
        let user = nix::unistd::User::from_name("nobody").ok().flatten()?;
        Some(Self {
            uid: user.uid.as_raw(),
            gid: user.gid.as_raw(),
        })
    }
}

/// Env var naming the fd an Engine hook writes its report to (I.cli
/// `engine-hook`).
pub const HOOK_FD_ENV: &str = "TUNNELKEEPER_HOOK_FD";
/// The fd number of the hook pipe in the Engine (and the hooks it runs).
pub const HOOK_FD: RawFd = 3;

/// A pipe for `engine-hook` reports (openconnect `--script`, T25): the
/// write end becomes fd [`HOOK_FD`] in the Engine, inherited by the hooks it
/// runs, named by [`HOOK_FD_ENV`]. Returns the read end; it reaches EOF when
/// the Engine and every hook have exited.
pub fn hook_pipe(spawn: &mut Spawn) -> io::Result<tokio::net::unix::pipe::Receiver> {
    // CLOEXEC on both ends: no other child spawned meanwhile inherits them.
    let (read, write) = std::io::pipe()?;
    spawn.fds.push((write.into(), HOOK_FD));
    spawn
        .env
        .push((HOOK_FD_ENV.into(), HOOK_FD.to_string().into()));
    tokio::net::unix::pipe::Receiver::from_owned_fd(read.into())
}

/// Test-only signal injection seam (`T42`).
#[cfg(any(test, feature = "test-engines"))]
pub type Signaler = Arc<dyn Fn(i32, nix::sys::signal::Signal) -> nix::Result<()> + Send + Sync>;

/// How to run a verified Engine.
pub struct Spawn {
    pub args: Vec<OsString>,
    /// The whole environment: nothing is inherited.
    pub env: Vec<(OsString, OsString)>,
    /// Open a stdin pipe (`--cookie-on-stdin`, `--passwd-on-stdin`).
    pub stdin: bool,
    /// Extra fds: `(fd, n)` appears as fd `n` ≥ 3 in the Engine.
    pub fds: Vec<(OwnedFd, RawFd)>,
    /// Run as this user (macOS: from the unprivileged copy dir).
    pub user: Option<RunAs>,
    /// Deliver a partial stderr line after this much silence (prompt
    /// detection). stdout lines always wait for their newline or EOF.
    pub prompt_quiet: Option<Duration>,
    pub redact: Redact,
    /// Raw lines for the adapter, all sent before the exit report.
    pub lines: Option<mpsc::UnboundedSender<Line>>,
    pub grace: Duration,
    #[cfg(any(test, feature = "test-engines"))]
    pub signaler: Option<Signaler>,
}

impl Spawn {
    pub fn new(args: Vec<OsString>, redact: Redact) -> Self {
        Self {
            args,
            env: Vec::new(),
            stdin: false,
            fds: Vec::new(),
            user: None,
            prompt_quiet: None,
            redact,
            lines: None,
            grace: STOP_GRACE,
            #[cfg(any(test, feature = "test-engines"))]
            signaler: None,
        }
    }
}

/// How an Engine process ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Exit {
    pub code: Option<i32>,
    pub signal: Option<i32>,
    /// A stop came before the exit was seen. An unrequested exit the adapter
    /// did not classify is a crash (V34).
    pub requested: bool,
}

impl Exit {
    fn new(status: Option<ExitStatus>, requested: bool) -> Self {
        Self {
            code: status.and_then(|s| s.code()),
            signal: status.and_then(|s| s.signal()),
            requested,
        }
    }
}

/// A checked Engine, ready to run once.
#[derive(Debug)]
pub struct Verified {
    engine: Engine,
    path: PathBuf,
    /// A private copy: removed after the Engine exits. Unlinking it right
    /// after exec gets a non-Apple-signed Engine SIGKILLed on macOS (B12).
    temporary: bool,
}

impl Verified {
    pub fn engine(&self) -> Engine {
        self.engine
    }

    /// Unchecked: tests only (`test-engines` is enabled from dev-dependencies).
    #[cfg(any(test, feature = "test-engines"))]
    pub fn unchecked(engine: Engine, path: &str) -> Self {
        Self {
            engine,
            path: path.into(),
            temporary: false,
        }
    }

    /// Run it as our child, in our process group (dies with the Daemon).
    pub fn spawn(self, spawn: Spawn) -> io::Result<Running> {
        let result = self.start(spawn);
        if result.is_err() && self.temporary {
            let _ = std::fs::remove_file(&self.path);
        }
        result
    }

    fn start(&self, spawn: Spawn) -> io::Result<Running> {
        let mut std_cmd = std::process::Command::new(&self.path);
        std_cmd
            .args(&spawn.args)
            .env_clear()
            .envs(spawn.env.iter().map(|(k, v)| (k, v)))
            .current_dir("/")
            .stdin(if spawn.stdin {
                Stdio::piped()
            } else {
                Stdio::null()
            })
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        if let Some(user) = spawn.user {
            use std::os::unix::process::CommandExt;
            // std: setgid, then (as root) setgroups(0), then setuid.
            std_cmd.gid(user.gid).uid(user.uid);
        }
        tunnelkeeper_platform::child::map_fds(&mut std_cmd, spawn.fds)?;
        let mut cmd = tokio::process::Command::from(std_cmd);
        cmd.kill_on_drop(true);
        let mut child = cmd.spawn()?;
        let pid = child.id().unwrap_or(0);
        let name = file_name(self.engine);
        tracing::info!(engine = name, pid, "Engine started");
        let killer = Killer {
            engine: self.engine,
            #[cfg(any(test, feature = "test-engines"))]
            signaler: spawn.signaler,
        };
        let stdin = child.stdin.take();
        let out = child.stdout.take().map(|s| {
            tokio::spawn(pump(
                s,
                Stream::Stdout,
                self.engine,
                // Prompts come on stderr; a late stdout chunk (`RESOLVE=`
                // has no newline) must stay one line.
                None,
                spawn.redact.clone(),
                spawn.lines.clone(),
            ))
        });
        let err = child.stderr.take().map(|s| {
            tokio::spawn(pump(
                s,
                Stream::Stderr,
                self.engine,
                spawn.prompt_quiet,
                spawn.redact,
                spawn.lines,
            ))
        });
        let (stop_tx, stop_rx) = mpsc::unbounded_channel();
        let (exit_tx, exit_rx) = watch::channel(None);
        let copy = self.temporary.then(|| self.path.clone());
        tokio::spawn(supervise(
            child,
            copy,
            killer,
            spawn.grace,
            stop_rx,
            [out, err],
            exit_tx,
        ));
        Ok(Running {
            pid,
            stdin,
            handle: Handle {
                stop: stop_tx,
                exit: exit_rx,
            },
        })
    }
}

/// Starts Engine processes: the launcher (V12 check before every spawn) in
/// the Daemon, a stand-in in tests.
pub trait Spawner: Send + Sync + 'static {
    fn spawn(&self, engine: Engine, spawn: Spawn) -> Result<Running, String>;
}

impl Spawner for Launcher {
    fn spawn(&self, engine: Engine, spawn: Spawn) -> Result<Running, String> {
        let verified = match spawn.user {
            None => self.verify(engine),
            Some(_) => self.verify_unprivileged(engine),
        };
        let verified = verified.map_err(|e| e.to_string())?;
        verified.spawn(spawn).map_err(|e| e.to_string())
    }
}

/// A running Engine. Dropping every [`Handle`] stops it; an adapter's
/// [`Procs`] holds a clone until the exit, so there only a stop request does.
pub struct Running {
    pub pid: u32,
    pub stdin: Option<ChildStdin>,
    pub handle: Handle,
}

#[derive(Clone)]
pub struct Handle {
    stop: mpsc::UnboundedSender<Ctl>,
    exit: watch::Receiver<Option<Exit>>,
}

enum Ctl {
    Stop,
    Signal(nix::sys::signal::Signal),
}

impl Handle {
    /// SIGTERM, grace, SIGKILL, without waiting: the exit arrives through
    /// [`Handle::exited`]. Call this, not [`Handle::stop`], while holding a
    /// lock others need (grace + drain can take ~6 s).
    pub fn request_stop(&self) {
        let _ = self.stop.send(Ctl::Stop);
    }

    /// Send `sig` while the Engine runs (openconnect SIGUSR2 = reconnect
    /// now). The supervisor sends it only before reaping the child, so a
    /// reused pid never gets it. A no-op once exited.
    pub fn signal(&self, sig: nix::sys::signal::Signal) {
        let _ = self.stop.send(Ctl::Signal(sig));
    }

    /// [`Handle::request_stop`], then wait for the exit (also when it had
    /// already ended on its own: then `requested` is false).
    pub async fn stop(&self) -> Exit {
        self.request_stop();
        self.exited().await
    }

    fn has_exited(&self) -> bool {
        self.exit.borrow().is_some()
    }

    /// Waits for the exit; output has reached EOF by then.
    pub async fn exited(&self) -> Exit {
        let mut exit = self.exit.clone();
        match exit.wait_for(Option::is_some).await {
            Ok(e) => e.expect("waited for Some"),
            // Supervisor gone without a report: cannot happen; treat as crash.
            Err(_) => Exit::new(None, false),
        }
    }
}

/// Every Engine process an adapter started, until it exits: what Daemon
/// stop waits for (V38). Its [`Handle`] clones keep a process from being
/// stopped by handle drop; adapters stop theirs by request.
#[derive(Default)]
pub struct Procs(Vec<Handle>);

impl Procs {
    pub fn track(&mut self, handle: &Handle) {
        self.0.retain(|h| !h.has_exited());
        self.0.push(handle.clone());
    }

    /// Stops every tracked process and resolves once all have exited. One
    /// already stopping keeps its grace: the supervisor acts on the first
    /// stop request only.
    pub fn drain(&mut self) -> impl Future<Output = ()> + Send + 'static {
        self.0.retain(|h| !h.has_exited());
        let handles = self.0.clone();
        for h in &handles {
            h.request_stop();
        }
        async move {
            for h in handles {
                h.exited().await;
            }
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum SignalOutcome {
    Delivered,
    Exited,
    Refused,
}

struct Killer {
    engine: Engine,
    #[cfg(any(test, feature = "test-engines"))]
    signaler: Option<Signaler>,
}

impl Killer {
    fn send(&self, child: &Child, sig: nix::sys::signal::Signal) -> SignalOutcome {
        // Not reaped yet (`child.wait()` has not returned): the pid is ours.
        let Some(pid) = child.id().and_then(|p| i32::try_from(p).ok()) else {
            return SignalOutcome::Exited;
        };
        #[cfg(any(test, feature = "test-engines"))]
        let res = match &self.signaler {
            Some(signaler) => signaler(pid, sig),
            None => nix::sys::signal::kill(nix::unistd::Pid::from_raw(pid), sig),
        };
        #[cfg(not(any(test, feature = "test-engines")))]
        let res = nix::sys::signal::kill(nix::unistd::Pid::from_raw(pid), sig);
        match res {
            Ok(()) => SignalOutcome::Delivered,
            Err(nix::errno::Errno::ESRCH) => SignalOutcome::Exited,
            Err(e) => {
                tracing::error!(
                    engine = file_name(self.engine),
                    pid,
                    signal = sig.as_str(),
                    error = %e,
                    "Engine signal refused"
                );
                SignalOutcome::Refused
            }
        }
    }
}

fn handle_ctl(ctl: Option<Ctl>, child: &Child, killer: &Killer, stop_closed: &mut bool) {
    match ctl {
        Some(Ctl::Signal(sig)) => {
            let _ = killer.send(child, sig);
        }
        // Already stopping: keep the existing grace deadline.
        Some(Ctl::Stop) => {}
        None => *stop_closed = true,
    }
}

async fn supervise(
    mut child: Child,
    copy: Option<PathBuf>,
    killer: Killer,
    grace: Duration,
    mut stop: mpsc::UnboundedReceiver<Ctl>,
    pumps: [Option<tokio::task::JoinHandle<()>>; 2],
    exit_tx: watch::Sender<Option<Exit>>,
) {
    let engine = killer.engine;
    let (status, requested) = loop {
        tokio::select! {
            status = child.wait() => break (status, false),
            ctl = stop.recv() => match ctl {
                Some(Ctl::Signal(sig)) => {
                    let _ = killer.send(&child, sig);
                }
                // A stop request, or every Handle dropped.
                Some(Ctl::Stop) | None => {
                    let stop_closed = ctl.is_none();
                    break (
                        terminate(&mut child, &killer, grace, &mut stop, stop_closed).await,
                        true,
                    );
                }
            },
        }
    };
    let status = status
        .inspect_err(
            |e| tracing::warn!(engine = file_name(engine), error = %e, "Engine wait failed"),
        )
        .ok();
    for pump in pumps.into_iter().flatten() {
        let abort = pump.abort_handle();
        if tokio::time::timeout(DRAIN, pump).await.is_err() {
            abort.abort();
        }
    }
    if let Some(copy) = copy {
        let _ = std::fs::remove_file(copy);
    }
    let exit = Exit::new(status, requested);
    tracing::info!(engine = file_name(engine), ?exit, "Engine exited");
    let _ = exit_tx.send(Some(exit));
}

async fn terminate(
    child: &mut Child,
    killer: &Killer,
    grace: Duration,
    stop: &mut mpsc::UnboundedReceiver<Ctl>,
    mut stop_closed: bool,
) -> io::Result<ExitStatus> {
    use nix::sys::signal::Signal;

    let deadline = tokio::time::Instant::now() + grace;
    match killer.send(child, Signal::SIGTERM) {
        SignalOutcome::Exited => return wait_child(child, killer, stop, &mut stop_closed).await,
        SignalOutcome::Delivered => {
            if let Some(status) = wait_grace(child, killer, deadline, stop, &mut stop_closed).await
            {
                return status;
            }
        }
        SignalOutcome::Refused => {
            let mut retry_at = tokio::time::Instant::now() + STOP_RETRY;
            let mut delivered = false;
            loop {
                if retry_at >= deadline {
                    if let Some(status) =
                        wait_grace(child, killer, deadline, stop, &mut stop_closed).await
                    {
                        return status;
                    }
                    break;
                }
                tokio::select! {
                    status = child.wait() => return status,
                    _ = tokio::time::sleep_until(retry_at) => {
                        match killer.send(child, Signal::SIGTERM) {
                            SignalOutcome::Delivered => {
                                delivered = true;
                                break;
                            }
                            SignalOutcome::Exited => {
                                return wait_child(child, killer, stop, &mut stop_closed).await;
                            }
                            SignalOutcome::Refused => {
                                retry_at = tokio::time::Instant::now() + STOP_RETRY;
                            }
                        }
                    }
                    ctl = stop.recv(), if !stop_closed => {
                        handle_ctl(ctl, child, killer, &mut stop_closed);
                    }
                }
            }
            if delivered
                && let Some(status) =
                    wait_grace(child, killer, deadline, stop, &mut stop_closed).await
            {
                return status;
            }
        }
    }

    loop {
        match killer.send(child, Signal::SIGKILL) {
            SignalOutcome::Delivered | SignalOutcome::Exited => {
                return wait_child(child, killer, stop, &mut stop_closed).await;
            }
            SignalOutcome::Refused => {
                let retry_at = tokio::time::Instant::now() + STOP_RETRY;
                loop {
                    tokio::select! {
                        status = child.wait() => return status,
                        _ = tokio::time::sleep_until(retry_at) => break,
                        ctl = stop.recv(), if !stop_closed => {
                            handle_ctl(ctl, child, killer, &mut stop_closed);
                        }
                    }
                }
            }
        }
    }
}

async fn wait_grace(
    child: &mut Child,
    killer: &Killer,
    deadline: tokio::time::Instant,
    stop: &mut mpsc::UnboundedReceiver<Ctl>,
    stop_closed: &mut bool,
) -> Option<io::Result<ExitStatus>> {
    loop {
        tokio::select! {
            status = child.wait() => return Some(status),
            _ = tokio::time::sleep_until(deadline) => return None,
            ctl = stop.recv(), if !*stop_closed => {
                handle_ctl(ctl, child, killer, stop_closed);
            }
        }
    }
}

async fn wait_child(
    child: &mut Child,
    killer: &Killer,
    stop: &mut mpsc::UnboundedReceiver<Ctl>,
    stop_closed: &mut bool,
) -> io::Result<ExitStatus> {
    loop {
        tokio::select! {
            status = child.wait() => return status,
            ctl = stop.recv(), if !*stop_closed => {
                handle_ctl(ctl, child, killer, stop_closed);
            }
        }
    }
}

/// Lines of one stream until EOF; the last one may lack a newline. With
/// `quiet`, bytes without a newline go out as a partial line once the
/// stream has been silent that long.
async fn pump(
    mut stream: impl AsyncRead + Unpin,
    which: Stream,
    engine: Engine,
    quiet: Option<Duration>,
    redact: Redact,
    lines: Option<mpsc::UnboundedSender<Line>>,
) {
    let emit = |bytes: &[u8], partial: bool| {
        let text = String::from_utf8_lossy(bytes);
        let text = text.trim_end_matches(['\n', '\r']);
        log_line(engine, which, &redact(text));
        if let Some(tx) = &lines {
            let _ = tx.send(Line {
                stream: which,
                text: text.to_owned(),
                partial,
            });
        }
    };
    let mut pending = Vec::new();
    let mut chunk = [0u8; 4096];
    loop {
        // AsyncReadExt::read is cancel-safe: a timeout loses no bytes.
        let read = match quiet.filter(|_| !pending.is_empty()) {
            Some(quiet) => match tokio::time::timeout(quiet, stream.read(&mut chunk)).await {
                Ok(read) => read,
                Err(_) => {
                    emit(&pending, true);
                    pending.clear();
                    continue;
                }
            },
            None => stream.read(&mut chunk).await,
        };
        let n = match read {
            Ok(0) | Err(_) => break,
            Ok(n) => n,
        };
        pending.extend_from_slice(&chunk[..n]);
        while let Some(end) = pending.iter().position(|b| *b == b'\n') {
            emit(&pending[..=end], false);
            pending.drain(..=end);
        }
    }
    if !pending.is_empty() {
        emit(&pending, false);
    }
}

fn log_line(engine: Engine, stream: Stream, line: &str) {
    let line = match line.char_indices().nth(LOG_LINE_MAX) {
        Some((cut, _)) => &line[..cut],
        None => line,
    };
    let stream = match stream {
        Stream::Stdout => "stdout",
        Stream::Stderr => "stderr",
    };
    // tracing targets are static: one arm per Engine (§C.arch `engine.<name>`).
    match engine {
        Engine::Openvpn2 => tracing::info!(target: "engine.openvpn", stream, "{line}"),
        Engine::Openconnect => tracing::info!(target: "engine.openconnect", stream, "{line}"),
        Engine::Charon => tracing::info!(target: "engine.charon", stream, "{line}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;
    use std::time::Instant;
    use tokio::io::AsyncWriteExt;

    fn same() -> Redact {
        Arc::new(|s: &str| s.to_owned())
    }

    fn sh(script: &str) -> Spawn {
        let mut s = Spawn::new(vec!["-c".into(), script.into()], same());
        s.grace = Duration::from_millis(300);
        s
    }

    fn run(script: &str, spawn: impl FnOnce(&mut Spawn)) -> Running {
        let mut s = sh(script);
        spawn(&mut s);
        Verified::unchecked(Engine::Charon, "/bin/sh")
            .spawn(s)
            .unwrap()
    }

    fn sha256_of(path: &str) -> [u8; 32] {
        Sha256::digest(std::fs::read(path).unwrap()).into()
    }

    fn write_exec(path: &Path, body: &str) {
        std::fs::write(path, body).unwrap();
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755)).unwrap();
    }

    #[test]
    fn helpers_next_to_own_executable() {
        if cfg!(target_os = "macos") {
            assert_eq!(
                helpers_dir(Path::new(
                    "/Applications/Tunnelkeeper.app/Contents/MacOS/tunnelkeeper"
                )),
                Some(PathBuf::from(
                    "/Applications/Tunnelkeeper.app/Contents/Helpers"
                ))
            );
        } else {
            assert_eq!(
                helpers_dir(Path::new("/usr/bin/tunnelkeeper")),
                Some(PathBuf::from("/usr/libexec/tunnelkeeper"))
            );
        }
        assert_eq!(helpers_dir(Path::new("/tunnelkeeper")), None);
        assert_eq!(
            identifier(Engine::Openvpn2),
            "space.noomz.tunnelkeeper.engine.openvpn"
        );
    }

    #[test]
    fn embedded_sums_parse_strictly() {
        let hex = "ab".repeat(32);
        let sums = parse_sums(&format!("openvpn:{hex}, charon:{}", "CD".repeat(32))).unwrap();
        assert_eq!(sums["openvpn"], [0xab; 32]);
        assert_eq!(sums["charon"], [0xcd; 32]);
        for bad in [
            "",
            "openvpn",
            &format!("bash:{hex}"),
            &format!("openvpn:{}", "ab".repeat(31)),
            &format!("openvpn:{hex},openvpn:{hex}"),
            &format!("openvpn:{}", "zz".repeat(32)),
        ] {
            assert!(parse_sums(bad).is_err(), "{bad:?}");
        }
    }

    /// V12: every refusal path; positive controls on root-owned / Apple-signed
    /// system binaries show the checks can pass.
    #[test]
    fn refuse_unsigned_engine() {
        let dir = tempfile::tempdir().unwrap();
        let helpers = dir.path().join("Helpers");
        std::fs::create_dir(&helpers).unwrap();
        write_exec(&helpers.join("charon"), "#!/bin/sh\n");
        if nix::unistd::geteuid().is_root() {
            // L1 runs as root: the fixture must still be someone else's.
            for p in [dir.path(), helpers.as_path(), &helpers.join("charon")] {
                std::os::unix::fs::chown(p, Some(65534), None).unwrap();
            }
        }

        // Linux rule, on a user-owned bundle.
        let owned = Launcher::new(
            Some(helpers.clone()),
            Trust::Owned { sums: None },
            dir.path(),
        );
        assert!(matches!(
            owned.verify(Engine::Charon),
            Err(Refused::NotRootOwned(_))
        ));
        assert!(matches!(
            owned.verify(Engine::Openvpn2),
            Err(Refused::Missing(..))
        ));
        let none = Launcher::new(None, Trust::Owned { sums: None }, dir.path());
        assert!(matches!(
            none.verify(Engine::Charon),
            Err(Refused::NoBundle)
        ));
        let bad = Launcher::new(
            Some(helpers.clone()),
            Trust::Owned {
                sums: Some(Err(())),
            },
            dir.path(),
        );
        assert!(matches!(
            bad.verify(Engine::Charon),
            Err(Refused::BadEmbeddedHashes)
        ));

        // Linux rule, on a root-owned binary: passes alone and with its hash.
        let sh = Path::new("/bin/sh");
        assert!(check_owned(sh, Engine::Charon, None).is_ok());
        let mut sums = Sums::new();
        sums.insert("charon".into(), sha256_of("/bin/sh"));
        assert!(check_owned(sh, Engine::Charon, Some(&Ok(sums.clone()))).is_ok());
        assert!(matches!(
            check_owned(sh, Engine::Openvpn2, Some(&Ok(sums.clone()))),
            Err(Refused::NoHash)
        ));
        sums.insert("charon".into(), [0; 32]);
        assert!(matches!(
            check_owned(sh, Engine::Charon, Some(&Ok(sums))),
            Err(Refused::HashMismatch)
        ));
        let not_exec = dir.path().join("plain");
        std::fs::write(&not_exec, "x").unwrap();
        assert!(matches!(
            check_owned_chain(&not_exec),
            Err(Refused::NotExecutable(_))
        ));
        assert!(matches!(
            check_owned_chain(dir.path()),
            Err(Refused::NotRegularFile(_))
        ));

        #[cfg(target_os = "macos")]
        refuse_unsigned_engine_macos(dir.path(), &helpers);
    }

    #[cfg(target_os = "macos")]
    fn refuse_unsigned_engine_macos(root: &Path, helpers: &Path) {
        use std::process::Command;
        let apple_leaf = tunnelkeeper_platform::codesign::verified_signer(Path::new("/bin/sleep"))
            .unwrap()
            .leaf
            .unwrap();
        let signer = |leaf: Option<Vec<u8>>| {
            Launcher::new(
                Some(helpers.into()),
                Trust::Signer { leaf },
                &root.join("run"),
            )
        };
        std::fs::create_dir(root.join("run")).unwrap();
        // Unsigned Daemon: nothing runs.
        assert!(matches!(
            signer(None).verify(Engine::Charon),
            Err(Refused::NoOwnSigner)
        ));
        let l = signer(Some(apple_leaf.clone()));
        // Unsigned Engine (a script).
        assert!(matches!(
            l.verify(Engine::Charon),
            Err(Refused::Signature(_))
        ));
        // Ad-hoc signed, right identifier, no certificate.
        let adhoc = helpers.join("openvpn");
        std::fs::copy("/bin/sleep", &adhoc).unwrap();
        let ok = Command::new("codesign")
            .args([
                "-f",
                "-s",
                "-",
                "-i",
                "space.noomz.tunnelkeeper.engine.openvpn",
            ])
            .arg(&adhoc)
            .status()
            .unwrap()
            .success();
        assert!(ok, "ad-hoc codesign");
        assert!(matches!(l.verify(Engine::Openvpn2), Err(Refused::Leaf)));
        // Right leaf, wrong identifier.
        std::fs::copy("/bin/sleep", helpers.join("openconnect")).unwrap();
        assert!(matches!(
            l.verify(Engine::Openconnect),
            Err(Refused::Identifier(Some(id))) if id == "com.apple.sleep"
        ));
        // Refused copies are gone; the copy dir is private.
        let copies = root.join("run/engines");
        assert_eq!(std::fs::read_dir(&copies).unwrap().count(), 0);
        let mode = std::fs::metadata(&copies).unwrap().mode() & 0o777;
        assert_eq!(mode, 0o700);
        // Unprivileged copies: same check, dir exec-only for others.
        assert!(matches!(
            l.verify_unprivileged(Engine::Charon),
            Err(Refused::Signature(_))
        ));
        let user_copies = root.join("run-user");
        assert_eq!(std::fs::read_dir(&user_copies).unwrap().count(), 0);
        let mode = std::fs::metadata(&user_copies).unwrap().mode() & 0o777;
        assert_eq!(mode, 0o711);
        std::fs::set_permissions(&user_copies, std::fs::Permissions::from_mode(0o751)).unwrap();
        assert!(matches!(
            l.verify_unprivileged(Engine::Charon),
            Err(Refused::CopyDir(_))
        ));
        // Positive control: identifier + leaf of an Apple binary.
        assert!(check_signed(Path::new("/bin/sleep"), "com.apple.sleep", &apple_leaf).is_ok());
        assert!(matches!(
            check_signed(Path::new("/bin/sleep"), "com.apple.sleep", b"other"),
            Err(Refused::Leaf)
        ));
        // A copy dir others can reach is refused.
        std::fs::set_permissions(&copies, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert!(matches!(
            l.verify(Engine::Openvpn2),
            Err(Refused::CopyDir(_))
        ));
    }

    /// V12 positive path end to end (macOS): an Engine signed with the same
    /// self-signed certificate as the "Daemon" is copied, checked, run from
    /// the copy, and the copy removed (§C.pkg: dev + L2 CI sign this way).
    #[cfg(target_os = "macos")]
    #[tokio::test]
    async fn self_signed_engine_verifies_and_runs() {
        use std::process::Command;
        let dir = tempfile::tempdir().unwrap();
        let helpers = dir.path().join("Helpers");
        let run_dir = dir.path().join("run");
        std::fs::create_dir(&helpers).unwrap();
        std::fs::create_dir(&run_dir).unwrap();
        // The signer recipe of L2 and the package job: a throwaway identity
        // in a temp keychain, deleted when the script ends.
        let engine = dir.path().join("signed");
        std::fs::copy("/bin/sleep", &engine).unwrap();
        let mut pair = engine.clone().into_os_string();
        pair.push("=space.noomz.tunnelkeeper.engine.charon");
        let out = Command::new(concat!(env!("CARGO_MANIFEST_DIR"), "/../../ci/l2/sign.sh"))
            .arg(dir.path().join("keys"))
            .arg(pair)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        std::fs::rename(&engine, helpers.join("charon")).unwrap();
        let signer =
            tunnelkeeper_platform::codesign::verified_signer(&helpers.join("charon")).unwrap();
        assert_eq!(
            signer.identifier.as_deref(),
            Some("space.noomz.tunnelkeeper.engine.charon")
        );
        let launcher = Launcher::new(Some(helpers), Trust::Signer { leaf: signer.leaf }, &run_dir);
        let verified = launcher.verify(Engine::Charon).unwrap();
        let copies = run_dir.join("engines");
        assert_eq!(std::fs::read_dir(&copies).unwrap().count(), 1);
        let running = verified
            .spawn(Spawn::new(vec!["1".into()], same()))
            .unwrap();
        // Kept while it runs: unlinked at once, macOS SIGKILLs it (B12).
        assert_eq!(std::fs::read_dir(&copies).unwrap().count(), 1);
        let exit = running.handle.exited().await;
        assert_eq!(exit.code, Some(0), "{exit:?}");
        assert_eq!(
            std::fs::read_dir(&copies).unwrap().count(),
            0,
            "copy removed after exit"
        );
        // Run as another user: the copy is root 0555 in the 0711 dir.
        let verified = launcher.verify_unprivileged(Engine::Charon).unwrap();
        let user_copies = dir.path().join("run-user");
        let copy = std::fs::read_dir(&user_copies)
            .unwrap()
            .next()
            .unwrap()
            .unwrap()
            .path();
        assert_eq!(std::fs::metadata(&copy).unwrap().mode() & 0o777, 0o555);
        assert_eq!(
            std::fs::metadata(&user_copies).unwrap().mode() & 0o777,
            0o711
        );
        let exit = verified
            .spawn(Spawn::new(vec!["0".into()], same()))
            .unwrap()
            .handle
            .exited()
            .await;
        assert_eq!(exit.code, Some(0), "{exit:?}");
        assert!(!copy.exists(), "user copy removed after exit");
        // A copy an earlier Daemon left goes at start.
        std::fs::write(copies.join("charon.1.0"), "stale").unwrap();
        std::fs::write(user_copies.join("charon.1.0"), "stale").unwrap();
        launcher.clear_copies();
        assert_eq!(std::fs::read_dir(&copies).unwrap().count(), 0);
        assert_eq!(std::fs::read_dir(&user_copies).unwrap().count(), 0);
    }

    /// V34 (launcher half): an exit nobody asked for is reported unrequested,
    /// with its signal.
    #[tokio::test]
    async fn engine_crash_cleanup_reports_unrequested_exit() {
        let running = run("kill -SEGV $$", |_| {});
        let exit = running.handle.exited().await;
        assert_eq!(
            exit,
            Exit {
                code: None,
                signal: Some(libc_sig::SEGV),
                requested: false
            }
        );
    }

    mod libc_sig {
        pub const SEGV: i32 = nix::sys::signal::Signal::SIGSEGV as i32;
        pub const TERM: i32 = nix::sys::signal::Signal::SIGTERM as i32;
        pub const KILL: i32 = nix::sys::signal::Signal::SIGKILL as i32;
    }

    #[tokio::test]
    async fn stop_is_requested_sigterm() {
        let running = run("exec sleep 30", |_| {});
        let exit = running.handle.stop().await;
        assert_eq!(exit.signal, Some(libc_sig::TERM));
        assert!(exit.requested);
        // Stop after the end returns the same exit.
        assert_eq!(running.handle.stop().await, exit);
    }

    #[tokio::test]
    async fn stop_escalates_to_sigkill_after_grace() {
        let (tx, mut rx) = mpsc::unbounded_channel();
        let running = run("trap '' TERM; echo ready; exec sleep 30", |s| {
            s.lines = Some(tx)
        });
        assert_eq!(rx.recv().await.unwrap().text, "ready");
        let start = Instant::now();
        let exit = running.handle.stop().await;
        assert_eq!(exit.signal, Some(libc_sig::KILL));
        assert!(exit.requested);
        assert!(start.elapsed() >= Duration::from_millis(300));
    }

    /// V38 (launcher half): drain resolves only once every process exited,
    /// SIGKILL after grace included; a process already stopping keeps the
    /// grace its first stop started. Grace 3 s, first stop 2.5 s before the
    /// drain: kept = done at ~3 s, restarted = ~5.5 s; the bound sits between.
    #[tokio::test]
    async fn procs_drain_waits_for_every_exit() {
        let (tx, mut rx) = mpsc::unbounded_channel();
        let stubborn = run("trap '' TERM; echo ready; exec sleep 30", |s| {
            s.lines = Some(tx);
            s.grace = Duration::from_secs(3);
        });
        assert_eq!(rx.recv().await.unwrap().text, "ready");
        let plain = run("exec sleep 30", |_| {});
        let mut procs = Procs::default();
        procs.track(&stubborn.handle);
        procs.track(&plain.handle);
        let start = Instant::now();
        stubborn.handle.request_stop();
        tokio::time::sleep(Duration::from_millis(2500)).await;
        procs.drain().await;
        let took = start.elapsed();
        assert!(took >= Duration::from_secs(3), "grace kept: {took:?}");
        assert!(
            took < Duration::from_millis(4250),
            "grace not restarted: {took:?}"
        );
        let (s, p) = (stubborn.handle.exited().await, plain.handle.exited().await);
        assert_eq!((s.signal, s.requested), (Some(libc_sig::KILL), true));
        assert_eq!((p.signal, p.requested), (Some(libc_sig::TERM), true));
        procs.drain().await;
    }

    #[tokio::test]
    async fn dropping_every_handle_stops_it() {
        let running = run("exec sleep 30", |_| {});
        let pid = nix::unistd::Pid::from_raw(running.pid as i32);
        drop(running);
        for _ in 0..50 {
            if nix::sys::signal::kill(pid, None).is_err() {
                return;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        panic!("Engine outlived its handles");
    }

    #[tokio::test]
    async fn last_lines_arrive_before_exit() {
        let (tx, mut rx) = mpsc::unbounded_channel();
        let running = run("echo out; echo err >&2; exit 3", |s| s.lines = Some(tx));
        let exit = running.handle.exited().await;
        assert_eq!((exit.code, exit.requested), (Some(3), false));
        let mut got = Vec::new();
        while let Ok(line) = rx.try_recv() {
            got.push((line.stream, line.text));
        }
        got.sort_by_key(|(s, _)| *s == Stream::Stderr);
        assert_eq!(
            got,
            [
                (Stream::Stdout, "out".into()),
                (Stream::Stderr, "err".into())
            ]
        );
    }

    fn drain(rx: &mut mpsc::UnboundedReceiver<Line>) -> Vec<(String, bool)> {
        let mut got = Vec::new();
        while let Ok(l) = rx.try_recv() {
            got.push((l.text, l.partial));
        }
        got
    }

    /// openconnect prompts on stderr with no newline, then blocks on stdin
    /// (T25): the prompt arrives as a partial line; the answer's output
    /// starts a fresh line.
    #[tokio::test]
    async fn prompt_without_newline_arrives_after_quiet() {
        let (tx, mut rx) = mpsc::unbounded_channel();
        let mut running = run(
            "printf 'Password: ' >&2; read a; printf 'got %s\\n' \"$a\" >&2",
            |s| {
                s.stdin = true;
                s.prompt_quiet = Some(Duration::from_millis(100));
                s.lines = Some(tx);
            },
        );
        let prompt = rx.recv().await.unwrap();
        assert_eq!(
            (prompt.stream, prompt.text.as_str(), prompt.partial),
            (Stream::Stderr, "Password: ", true)
        );
        let mut stdin = running.stdin.take().unwrap();
        stdin.write_all(b"pw\n").await.unwrap();
        running.handle.exited().await;
        assert_eq!(drain(&mut rx), [("got pw".into(), false)]);
    }

    /// A line written in pieces faster than the quiet stays one line.
    #[tokio::test]
    async fn quick_pieces_stay_one_line() {
        let (tx, mut rx) = mpsc::unbounded_channel();
        let running = run("printf ab; sleep 0.05; printf 'c\\n'; printf tail", |s| {
            s.prompt_quiet = Some(Duration::from_millis(500));
            s.lines = Some(tx);
        });
        running.handle.exited().await;
        assert_eq!(
            drain(&mut rx),
            [("abc".into(), false), ("tail".into(), false)]
        );
    }

    /// stdout never yields partial lines: `RESOLVE=` without newline (T25)
    /// arrives whole at EOF, even with `prompt_quiet` set.
    #[tokio::test]
    async fn stdout_waits_for_newline_with_quiet() {
        let (tx, mut rx) = mpsc::unbounded_channel();
        let running = run("printf 'RES'; sleep 0.3; printf 'OLVE='", |s| {
            s.prompt_quiet = Some(Duration::from_millis(50));
            s.lines = Some(tx);
        });
        running.handle.exited().await;
        assert_eq!(drain(&mut rx), [("RESOLVE=".into(), false)]);
    }

    /// Handle::signal reaches the running Engine; after exit it is a no-op.
    #[tokio::test]
    async fn signal_reaches_running_engine() {
        let (tx, mut rx) = mpsc::unbounded_channel();
        let running = run(
            "trap 'echo usr2; exit 0' USR2; echo ready; while :; do sleep 0.02; done",
            |s| s.lines = Some(tx),
        );
        assert_eq!(rx.recv().await.unwrap().text, "ready");
        running.handle.signal(nix::sys::signal::Signal::SIGUSR2);
        let exit = running.handle.exited().await;
        assert_eq!((exit.code, exit.requested), (Some(0), false));
        assert_eq!(drain(&mut rx), [("usr2".into(), false)]);
        running.handle.signal(nix::sys::signal::Signal::SIGUSR2);
    }

    /// Without `prompt_quiet` a stalled line waits for its newline.
    #[tokio::test]
    async fn no_partial_lines_unless_asked() {
        let (tx, mut rx) = mpsc::unbounded_channel();
        let running = run("printf ab; sleep 0.3; echo c", |s| s.lines = Some(tx));
        running.handle.exited().await;
        assert_eq!(drain(&mut rx), [("abc".into(), false)]);
    }

    /// The hook pipe reaches the Engine at fd 3, named in its env, and the
    /// hooks it runs (grandchildren) inherit it.
    #[tokio::test]
    async fn hook_pipe_reaches_engine_and_its_hooks() {
        use tokio::io::AsyncReadExt as _;
        let (tx, mut rx) = mpsc::unbounded_channel();
        let mut hook = None;
        let running = run(
            "echo \"$TUNNELKEEPER_HOOK_FD\"; /bin/sh -c 'echo from-hook >&3'",
            |s| {
                hook = Some(hook_pipe(s).unwrap());
                s.lines = Some(tx);
            },
        );
        let mut report = String::new();
        hook.unwrap().read_to_string(&mut report).await.unwrap();
        assert_eq!(report, "from-hook\n");
        running.handle.exited().await;
        assert_eq!(drain(&mut rx), [("3".into(), false)]);
    }

    /// `user` sets uid and gid before exec. As root (L1) the Engine runs as
    /// nobody with no supplementary groups; otherwise as ourselves.
    #[tokio::test]
    async fn runs_as_given_user() {
        let me = RunAs {
            uid: nix::unistd::getuid().as_raw(),
            gid: nix::unistd::getgid().as_raw(),
        };
        let user = if me.uid == 0 {
            RunAs::nobody().expect("nobody exists")
        } else {
            me
        };
        let (tx, mut rx) = mpsc::unbounded_channel();
        let running = run("id -u; id -g; id -G", |s| {
            s.user = Some(user);
            s.lines = Some(tx);
        });
        assert_eq!(running.handle.exited().await.code, Some(0));
        let got: Vec<String> = drain(&mut rx).into_iter().map(|(t, _)| t).collect();
        assert_eq!(got[0], user.uid.to_string());
        assert_eq!(got[1], user.gid.to_string());
        if me.uid == 0 {
            assert_eq!(got[2], user.gid.to_string(), "supplementary groups dropped");
        }
    }

    #[test]
    fn nobody_resolves() {
        let nobody = RunAs::nobody().expect("nobody exists");
        assert_ne!(nobody.uid, 0);
        assert_ne!(nobody.gid, 0);
    }

    #[tokio::test]
    async fn environment_is_only_what_the_adapter_gives() {
        let (tx, mut rx) = mpsc::unbounded_channel();
        let running = run(r#"echo "[$HOME][$FOO]"; pwd"#, |s| {
            s.env = vec![("FOO".into(), "bar".into())];
            s.lines = Some(tx);
        });
        running.handle.exited().await;
        assert_eq!(rx.try_recv().unwrap().text, "[][bar]");
        assert_eq!(rx.try_recv().unwrap().text, "/");
    }

    #[tokio::test]
    async fn stdin_and_extra_fds_reach_the_engine() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("cert");
        std::fs::write(&path, "from-fd\n").unwrap();
        let fd: OwnedFd = std::fs::File::open(&path).unwrap().into();
        let (tx, mut rx) = mpsc::unbounded_channel();
        let mut running = run("read a; echo \"$a\"; cat <&3", |s| {
            s.stdin = true;
            s.fds = vec![(fd, 3)];
            s.lines = Some(tx);
        });
        let mut stdin = running.stdin.take().unwrap();
        stdin.write_all(b"from-stdin\n").await.unwrap();
        drop(stdin);
        assert_eq!(running.handle.exited().await.code, Some(0));
        assert_eq!(rx.try_recv().unwrap().text, "from-stdin");
        assert_eq!(rx.try_recv().unwrap().text, "from-fd");
    }
}
