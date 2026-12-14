//! macOS app lifecycle (T33, §C.gui): register the Daemon, guide its approval, move the app to
//! `/Applications`, install the CLI link. Decisions are pure functions here (L0 on every OS); the
//! macOS side gathers facts and runs them. Health stays the socket alone (V28).

use std::path::{Path, PathBuf};

pub const APPLICATIONS: &str = "/Applications";
/// Where "Install command-line tool" puts the link (§C.pkg).
pub const CLI_LINK: &str = "/usr/local/bin/tunnelkeeper";

/// The `.app` around this executable, when it runs from a bundle (`X.app/Contents/MacOS/exe`).
pub fn bundle_of(exe: &Path) -> Option<PathBuf> {
    let macos = exe.parent()?;
    let contents = macos.parent()?;
    let bundle = contents.parent()?;
    let is_app = bundle.extension().is_some_and(|e| e == "app");
    (macos.file_name()? == "MacOS" && contents.file_name()? == "Contents" && is_app)
        .then(|| bundle.to_owned())
}

pub fn in_applications(bundle: &Path) -> bool {
    bundle.parent() == Some(Path::new(APPLICATIONS))
}

/// The CLI inside a bundle.
pub fn cli_in(bundle: &Path) -> PathBuf {
    bundle.join("Contents/MacOS/tunnelkeeper")
}

/// What is at [`CLI_LINK`] now.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Existing {
    Nothing,
    /// A symlink, with its target as written (may dangle).
    Link(PathBuf),
    /// A file or directory that is not a symlink: someone else's.
    Other,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CliAction {
    AlreadyInstalled,
    Install,
    Refuse,
}

pub fn cli_action(existing: &Existing, target: &Path) -> CliAction {
    match existing {
        Existing::Link(t) if t == target => CliAction::AlreadyInstalled,
        Existing::Nothing | Existing::Link(_) => CliAction::Install,
        Existing::Other => CliAction::Refuse,
    }
}

/// Settings › Command-line tool (T60): the state in words, and whether Install… may run.
/// `target`: this bundle's CLI; None = not running from /Applications.
pub fn cli_words(e: &Existing, target: Option<&Path>) -> (String, bool) {
    let Some(target) = target else {
        return ("Move Tunnelkeeper to Applications first.".into(), false);
    };
    match (cli_action(e, target), e) {
        (CliAction::AlreadyInstalled, _) => (format!("Installed at {CLI_LINK}."), false),
        (CliAction::Refuse, _) => (
            format!("{CLI_LINK} is another program; remove it first."),
            false,
        ),
        (CliAction::Install, Existing::Link(_)) => (
            format!("{CLI_LINK} points to another copy; Install… replaces the link."),
            true,
        ),
        (CliAction::Install, _) => ("Not installed.".into(), true),
    }
}

pub fn existing(link: &Path) -> Existing {
    match std::fs::symlink_metadata(link) {
        Err(_) => Existing::Nothing,
        Ok(m) if m.file_type().is_symlink() => {
            std::fs::read_link(link).map_or(Existing::Other, Existing::Link)
        }
        Ok(_) => Existing::Other,
    }
}

fn argv(args: &[&str]) -> Vec<String> {
    args.iter().map(|s| (*s).to_string()).collect()
}

fn path(p: &Path) -> &str {
    p.to_str().unwrap_or_default()
}

/// Root commands that put the CLI link in place (admin path).
pub fn cli_cmds(target: &Path) -> Vec<Vec<String>> {
    vec![
        argv(&["/bin/mkdir", "-p", "/usr/local/bin"]),
        argv(&["/bin/ln", "-sfn", path(target), CLI_LINK]),
    ]
}

/// Commands that copy the bundle to `dest` (admin path also removes an old copy first).
pub fn move_cmds(src: &Path, dest: &Path, remove_old: bool) -> Vec<Vec<String>> {
    let mut v = Vec::new();
    if remove_old {
        v.push(argv(&["/bin/rm", "-rf", path(dest)]));
    }
    v.push(argv(&["/usr/bin/ditto", path(src), path(dest)]));
    // The user already opened this copy once; translocation must not catch the moved one.
    v.push(argv(&[
        "/usr/bin/xattr",
        "-dr",
        "com.apple.quarantine",
        path(dest),
    ]));
    v
}

/// One shell word, single-quoted.
pub fn shell_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\\''"))
}

/// AppleScript source that runs `cmds` (joined by `&&`) as root after one admin password prompt.
pub fn admin_script(cmds: &[Vec<String>]) -> String {
    let sh = cmds
        .iter()
        .map(|c| {
            c.iter()
                .map(|a| shell_quote(a))
                .collect::<Vec<_>>()
                .join(" ")
        })
        .collect::<Vec<_>>()
        .join(" && ");
    let lit = sh.replace('\\', "\\\\").replace('"', "\\\"");
    format!("do shell script \"{lit}\" with administrator privileges")
}

/// macOS refuses `register` with code 1 for a moment after this process's own `unregister`
/// (B31). Any path counts: Repair, and the Daemon stop before an update (B54).
#[cfg(any(target_os = "macos", test))]
pub const EPERM_WINDOW: std::time::Duration = std::time::Duration::from_secs(30);

/// V47: a `register` this soon after our own `unregister` retries code 1 before reading it as
/// "disallowed in Login Items".
#[cfg(any(target_os = "macos", test))]
pub fn in_eperm_window(
    last_unregister: Option<std::time::Instant>,
    now: std::time::Instant,
) -> bool {
    last_unregister.is_some_and(|t| now.saturating_duration_since(t) < EPERM_WINDOW)
}

#[cfg(target_os = "macos")]
pub use mac::*;

#[cfg(target_os = "macos")]
mod mac {
    use std::path::{Path, PathBuf};
    use std::process::Command;
    use std::sync::Mutex;

    use tauri::{AppHandle, Manager};
    use tunnelkeeper_platform::macos_bundle;
    use tunnelkeeper_platform::macos_service::{self as sm, Service, Status};

    use super::*;
    use crate::model::{self, Facts, Note};

    /// The Daemon's plist in `Contents/Library/LaunchDaemons/` (§C.pkg, frozen id).
    pub const DAEMON_PLIST: &str = "space.noomz.tunnelkeeper.daemon.plist";
    /// File in the app data dir holding the bundle path the Daemon was registered from.
    pub const REGISTERED_AT: &str = "daemon-registered-at";

    const DAEMON: Service<'static> = Service::Daemon {
        plist: DAEMON_PLIST,
    };

    /// Tauri state: what this run learned about the Daemon registration.
    pub struct Lifecycle {
        bundle: Option<PathBuf>,
        data_dir: Option<PathBuf>,
        register_error: Mutex<Option<(isize, String)>>,
    }

    impl Lifecycle {
        pub fn new(data_dir: Option<PathBuf>) -> Self {
            let bundle = std::env::current_exe().ok().and_then(|e| bundle_of(&e));
            Self {
                bundle,
                data_dir,
                register_error: Mutex::default(),
            }
        }

        pub fn bundle(&self) -> Option<&Path> {
            self.bundle.as_deref()
        }

        /// A bundle outside `/Applications`. An unbundled dev binary is never asked to move.
        pub fn misplaced(&self) -> bool {
            self.bundle.as_deref().is_some_and(|b| !in_applications(b))
        }

        fn recorded(&self) -> Option<PathBuf> {
            let f = self.data_dir.as_ref()?.join(REGISTERED_AT);
            std::fs::read_to_string(f)
                .ok()
                .map(|s| PathBuf::from(s.trim_end()))
        }

        fn record(&self, bundle: &Path) {
            let Some(dir) = &self.data_dir else { return };
            let r = std::fs::create_dir_all(dir)
                .and_then(|()| std::fs::write(dir.join(REGISTERED_AT), path(bundle)));
            if let Err(e) = r {
                eprintln!("record register path: {e}");
            }
        }

        fn registered_here(&self) -> bool {
            self.bundle.is_some() && self.recorded().as_deref() == self.bundle.as_deref()
        }

        pub fn facts(&self) -> Facts {
            Facts {
                in_applications: self.bundle.as_deref().is_some_and(in_applications),
                registered_here: self.registered_here(),
                service: match sm::status(DAEMON) {
                    Status::NotRegistered | Status::NotFound => model::Service::Absent,
                    Status::Enabled => model::Service::Enabled,
                    Status::RequiresApproval => model::Service::RequiresApproval,
                    Status::Unknown(_) => model::Service::Unknown,
                },
                register_error: lock(&self.register_error).clone(),
            }
        }

        /// At start: register once from `/Applications` when not registered from here.
        pub fn start(&self) {
            let Some(b) = self.bundle.as_deref() else {
                return;
            };
            let absent = matches!(sm::status(DAEMON), Status::NotRegistered | Status::NotFound);
            if in_applications(b) && (!self.registered_here() || absent) {
                self.register();
            }
        }

        /// Register from this bundle; a registration from elsewhere (moved bundle) or a
        /// "Repair" goes first (unregister → register → approve, §C.gui).
        pub fn register(&self) {
            let Some(b) = self.bundle.clone().filter(|b| in_applications(b)) else {
                return;
            };
            if !matches!(sm::status(DAEMON), Status::NotRegistered | Status::NotFound)
                && let Err(e) = unregister_daemon()
            {
                eprintln!("unregister daemon: {e}");
            }
            let r = register_after(in_eperm_window(
                *lock(&UNREGISTERED_AT),
                std::time::Instant::now(),
            ));
            match &r {
                Ok(()) => self.record(&b),
                Err(e) => eprintln!("register daemon: {e}"),
            }
            *lock(&self.register_error) = r.err().map(|e| (e.code, e.message));
            if matches!(sm::status(DAEMON), Status::RequiresApproval) {
                sm::open_login_items_settings();
            }
        }
    }

    /// Right after our own `unregister`, macOS refuses `register` with code 1 (EPERM) for a
    /// moment (B31; T33 run: same call alone a few seconds later passes). Code 1 that outlasts
    /// the window is the real "disallowed in Login Items" (§C.gui quirks).
    /// When this process last unregistered the Daemon (V47).
    static UNREGISTERED_AT: Mutex<Option<std::time::Instant>> = Mutex::new(None);

    fn unregister_daemon() -> Result<(), sm::ServiceError> {
        sm::unregister(DAEMON)?;
        *lock(&UNREGISTERED_AT) = Some(std::time::Instant::now());
        Ok(())
    }

    fn register_after(unregistered: bool) -> Result<(), sm::ServiceError> {
        const TRIES: u32 = 10;
        const PAUSE: std::time::Duration = std::time::Duration::from_millis(500);
        let mut n = 1;
        loop {
            match sm::register(DAEMON) {
                Err(e) if unregistered && e.code == 1 && n < TRIES => {
                    n += 1;
                    std::thread::sleep(PAUSE);
                }
                r => {
                    if n > 1 {
                        eprintln!(
                            "register daemon: {} after {n} tries",
                            if r.is_ok() { "ok" } else { "failed" }
                        );
                    }
                    return r;
                }
            }
        }
    }

    fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
        m.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// Before an update (T61): unregister the Daemon and wait until its socket refuses, as
    /// `tunnelkeeper uninstall` does. The Daemon tears every Tunnel down as it stops (V38), and
    /// the bundle is never swapped under it (B12). Err: what to tell the user.
    pub fn stop_daemon(socket: &Path) -> Result<(), String> {
        use std::io::ErrorKind;
        use std::time::{Duration, Instant};
        /// Twice the Daemon's 10 s teardown deadline.
        const BOUND: Duration = Duration::from_secs(20);
        const POLL: Duration = Duration::from_millis(200);
        if !matches!(sm::status(DAEMON), Status::NotRegistered | Status::NotFound) {
            unregister_daemon()
                .map_err(|e| format!("Could not stop the Tunnelkeeper Daemon ({e})."))?;
        }
        let start = Instant::now();
        loop {
            match std::os::unix::net::UnixStream::connect(socket) {
                Ok(_) if start.elapsed() < BOUND => std::thread::sleep(POLL),
                Ok(_) => return Err("The Tunnelkeeper Daemon did not stop in time.".into()),
                Err(e)
                    if matches!(e.kind(), ErrorKind::ConnectionRefused | ErrorKind::NotFound) =>
                {
                    return Ok(());
                }
                Err(e) => return Err(format!("Could not check that the Daemon stopped ({e}).")),
            }
        }
    }

    /// Runs commands as this user; first failure stops.
    fn run(cmds: &[Vec<String>]) -> Result<(), String> {
        for c in cmds {
            let out = Command::new(&c[0])
                .args(&c[1..])
                .output()
                .map_err(|e| format!("{}: {e}", c[0]))?;
            if !out.status.success() {
                return Err(format!("{} failed ({})", c[0], out.status));
            }
        }
        Ok(())
    }

    /// Runs commands as root behind one admin password prompt. `Err("")` = the user cancelled.
    fn run_admin(cmds: &[Vec<String>]) -> Result<(), String> {
        let out = Command::new("/usr/bin/osascript")
            .arg("-e")
            .arg(admin_script(cmds))
            .output()
            .map_err(|e| format!("osascript: {e}"))?;
        if out.status.success() {
            return Ok(());
        }
        let err = String::from_utf8_lossy(&out.stderr);
        // -128 = userCanceledErr.
        Err(if err.contains("(-128)") {
            String::new()
        } else {
            err.trim().to_owned()
        })
    }

    fn writable(dir: &Path) -> bool {
        nix::unistd::access(dir, nix::unistd::AccessFlags::W_OK).is_ok()
    }

    /// Copies the app to `/Applications`, relaunches the copy once this process is gone, and
    /// returns; the caller quits. The old place goes to the Trash when it can (not a dmg).
    pub fn move_to_applications(lc: &Lifecycle) -> Result<PathBuf, String> {
        let here = lc.bundle().ok_or("not running from an app bundle")?;
        let src = macos_bundle::original_path(here).unwrap_or_else(|| here.to_owned());
        let name = src.file_name().ok_or("bundle has no name")?;
        let dest = Path::new(APPLICATIONS).join(name);
        if dest != src {
            let old = dest.exists();
            if writable(Path::new(APPLICATIONS)) {
                if old {
                    macos_bundle::trash(&dest)?;
                }
                run(&move_cmds(&src, &dest, false))?;
            } else {
                run_admin(&move_cmds(&src, &dest, old))?;
            }
            if let Err(e) = macos_bundle::trash(&src) {
                eprintln!("old copy kept ({}): {e}", src.display());
            }
        }
        relaunch_after_exit(&dest)?;
        Ok(dest)
    }

    /// `open` the copy once this pid is gone, so the two never run side by side.
    fn relaunch_after_exit(app: &Path) -> Result<(), String> {
        let script =
            "while /bin/kill -0 \"$1\" 2>/dev/null; do /bin/sleep 0.2; done; /usr/bin/open \"$2\"";
        Command::new("/bin/sh")
            .args([
                "-c",
                script,
                "sh",
                &std::process::id().to_string(),
                path(app),
            ])
            .spawn()
            .map(drop)
            .map_err(|e| format!("relaunch: {e}"))
    }

    /// "Install command-line tool": link [`CLI_LINK`] to this bundle's CLI.
    pub fn install_cli(lc: &Lifecycle) -> Note {
        let what = "Command-line tool".to_string();
        let Some(b) = lc.bundle().filter(|b| in_applications(b)) else {
            return Note::Refused(what, "Move Tunnelkeeper to Applications first.".into());
        };
        let target = cli_in(b);
        let link = Path::new(CLI_LINK);
        match cli_action(&existing(link), &target) {
            CliAction::AlreadyInstalled => {
                Note::Done(what, format!("{CLI_LINK} is already installed."))
            }
            CliAction::Refuse => Note::Refused(
                what,
                format!("{CLI_LINK} exists and is not a link; remove it first."),
            ),
            CliAction::Install => {
                let dir = link.parent().unwrap_or(Path::new("/"));
                let r = if dir.is_dir() && writable(dir) {
                    let _ = std::fs::remove_file(link);
                    std::os::unix::fs::symlink(&target, link).map_err(|e| e.to_string())
                } else {
                    run_admin(&cli_cmds(&target))
                };
                match r {
                    Ok(()) => Note::Done(what, format!("Installed {CLI_LINK}.")),
                    Err(e) if e.is_empty() => Note::Refused(what, "Cancelled.".into()),
                    Err(e) => Note::Refused(what, e),
                }
            }
        }
    }

    /// [`cli_words`] for this app.
    pub fn cli_status(lc: &Lifecycle) -> (String, bool) {
        let target = lc.bundle().filter(|b| in_applications(b)).map(cli_in);
        cli_words(&existing(Path::new(CLI_LINK)), target.as_deref())
    }

    pub fn state(app: &AppHandle) -> tauri::State<'_, Lifecycle> {
        app.state::<Lifecycle>()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// B54: the Restore after a failed update registers well after `stop_daemon`'s unregister,
    /// in another call; the retry must still apply.
    #[test]
    fn v47_register_retries_after_any_own_unregister() {
        use std::time::{Duration, Instant};
        let now = Instant::now();
        assert!(
            !in_eperm_window(None, now),
            "never unregistered: code 1 = disallowed"
        );
        assert!(in_eperm_window(Some(now), now));
        assert!(in_eperm_window(
            now.checked_sub(Duration::from_secs(3)),
            now
        ));
        assert!(!in_eperm_window(
            now.checked_sub(EPERM_WINDOW + Duration::from_secs(1)),
            now
        ));
        // A clock that reads earlier than the record still counts as recent.
        assert!(in_eperm_window(Some(now + Duration::from_secs(1)), now));
    }

    #[test]
    fn bundle_only_from_app_contents_macos() {
        let b = bundle_of(Path::new(
            "/Applications/Tunnelkeeper.app/Contents/MacOS/tunnelkeeper-gui",
        ));
        assert_eq!(
            b.as_deref(),
            Some(Path::new("/Applications/Tunnelkeeper.app"))
        );
        assert!(in_applications(b.as_deref().unwrap()));
        assert_eq!(
            bundle_of(Path::new("/repo/target/debug/tunnelkeeper-gui")),
            None
        );
        assert_eq!(bundle_of(Path::new("/x/Foo/Contents/MacOS/gui")), None);
        let dl = bundle_of(Path::new(
            "/Users/a/Downloads/Tunnelkeeper.app/Contents/MacOS/g",
        ))
        .unwrap();
        assert!(!in_applications(&dl));
        assert!(!in_applications(Path::new(
            "/Applications/Sub/Tunnelkeeper.app"
        )));
        assert_eq!(cli_in(&dl), dl.join("Contents/MacOS/tunnelkeeper"));
    }

    #[test]
    fn cli_link_states() {
        let t = Path::new("/Applications/Tunnelkeeper.app/Contents/MacOS/tunnelkeeper");
        assert_eq!(
            cli_action(&Existing::Link(t.into()), t),
            CliAction::AlreadyInstalled
        );
        assert_eq!(cli_action(&Existing::Nothing, t), CliAction::Install);
        // Elsewhere or dangling: ours to replace.
        assert_eq!(
            cli_action(&Existing::Link("/old/x".into()), t),
            CliAction::Install
        );
        assert_eq!(cli_action(&Existing::Other, t), CliAction::Refuse);
    }

    #[test]
    fn cli_words_per_state() {
        let t = Path::new("/Applications/Tunnelkeeper.app/Contents/MacOS/tunnelkeeper");
        assert!(!cli_words(&Existing::Nothing, None).1);
        assert_eq!(
            cli_words(&Existing::Link(t.into()), Some(t)),
            (format!("Installed at {CLI_LINK}."), false)
        );
        assert!(cli_words(&Existing::Link("/old".into()), Some(t)).1);
        assert!(!cli_words(&Existing::Other, Some(t)).1);
        assert_eq!(
            cli_words(&Existing::Nothing, Some(t)),
            ("Not installed.".into(), true)
        );
    }

    #[test]
    fn existing_reads_link_file_and_nothing() {
        let d = tempfile::tempdir().unwrap();
        let l = d.path().join("l");
        assert_eq!(existing(&l), Existing::Nothing);
        std::os::unix::fs::symlink("/nowhere/at/all", &l).unwrap();
        assert_eq!(existing(&l), Existing::Link("/nowhere/at/all".into()));
        let f = d.path().join("f");
        std::fs::write(&f, b"").unwrap();
        assert_eq!(existing(&f), Existing::Other);
    }

    #[test]
    fn commands_use_absolute_paths() {
        let all = [
            cli_cmds(Path::new("/A.app/Contents/MacOS/tunnelkeeper")),
            move_cmds(
                Path::new("/s/A.app"),
                Path::new("/Applications/A.app"),
                true,
            ),
        ];
        for c in all.iter().flatten() {
            assert!(c[0].starts_with('/'), "{c:?}");
        }
        assert_eq!(move_cmds(Path::new("/s"), Path::new("/d"), false).len(), 2);
    }

    #[test]
    fn admin_script_quotes_every_word() {
        let cmds = vec![vec![
            "/bin/ln".to_string(),
            "/a b/it's \"q\" \\ $(x)".to_string(),
        ]];
        let s = admin_script(&cmds);
        assert!(
            s.starts_with("do shell script \"") && s.ends_with("\" with administrator privileges")
        );
        // Undo AppleScript escaping, then the shell must see exactly two words.
        let body =
            &s["do shell script \"".len()..s.len() - "\" with administrator privileges".len()];
        let mut sh = String::new();
        let mut it = body.chars();
        while let Some(c) = it.next() {
            if c == '\\' {
                sh.push(it.next().unwrap());
            } else {
                assert_ne!(c, '"', "unescaped quote ends the AppleScript string");
                sh.push(c);
            }
        }
        let out = std::process::Command::new("/bin/sh")
            .args([
                "-c",
                &format!("printf '%s\\n' {}", &sh["'/bin/ln' ".len()..]),
            ])
            .output()
            .unwrap();
        assert_eq!(
            String::from_utf8(out.stdout).unwrap(),
            "/a b/it's \"q\" \\ $(x)\n"
        );
        assert!(sh.starts_with("'/bin/ln' "));
    }
}
