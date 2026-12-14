//! Updates (T61, §C.gui Auto-update). macOS: Sparkle 2, driven by our own user driver
//! (`macos_webview::sparkle`) and drawn in Settings › Updates; nothing installs without the user's
//! click. Installing stops the Daemon first (V38 teardown; B12: the bundle is never swapped under a
//! live Daemon) and records the Profiles that were up; the new app reconnects them once.
//! Linux: apt / the AUR update the packages; the GUI says how and, while the switch is on, tells
//! when GitHub has a newer release, checking at most once a day.
//! Decisions are pure here (L0 on every OS); the OS parts gather facts and run them.

use std::path::Path;

/// In the app data dir: Profiles to reconnect after an update, one per line.
pub const RECONNECT: &str = "reconnect-after-update";
/// At most this many Profiles are reconnected (the file is ours, but bounded all the same).
const RECONNECT_MAX: usize = 64;

// ---- reconnect after an update ----

/// The recorded Profiles, once: the file goes as it is read. Names that are not Profile names
/// are dropped.
pub fn take(dir: &Path) -> Vec<String> {
    let f = dir.join(RECONNECT);
    let Ok(body) = std::fs::read_to_string(&f) else {
        return Vec::new();
    };
    if let Err(e) = std::fs::remove_file(&f) {
        eprintln!("reconnect after update: {e}");
    }
    let mut v: Vec<String> = body
        .lines()
        .filter(|n| tunnelkeeper_profile::validate_name(n).is_ok())
        .map(str::to_owned)
        .collect();
    v.dedup();
    v.truncate(RECONNECT_MAX);
    v
}

/// Sparkle's side (macOS).
#[cfg(any(target_os = "macos", test))]
mod sparkle_model {
    use std::path::Path;

    use serde::Serialize;

    use super::RECONNECT;
    use crate::agent::LiveTunnel;
    use crate::model::clean;

    const NOTES_MAX: usize = 20;

    /// What Settings › Updates shows (macOS).
    #[derive(Debug, Clone, PartialEq, Eq, Serialize)]
    #[serde(tag = "kind", rename_all = "snake_case")]
    pub enum Stage {
        /// No updater in this build: the reason, for the page.
        Off {
            why: String,
        },
        Idle,
        Checking,
        UpToDate,
        Available {
            version: String,
            notes: Vec<String>,
            /// As the appcast wrote it (RFC 2822); the page formats it.
            date: Option<String>,
        },
        Downloading {
            got: u64,
            total: u64,
        },
        Extracting,
        /// Downloaded and waiting for Install and Relaunch.
        Ready {
            version: String,
        },
        /// The Daemon is stopping before the install.
        Stopping,
        Installing,
        Failed {
            why: String,
        },
    }

    /// `SPUUserUpdateStage` of a found update.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum Got {
        NotDownloaded,
        Downloaded,
        /// Downloaded and armed: Sparkle installs it when the app ends.
        Installing,
    }

    impl Got {
        pub fn of(stage: isize) -> Self {
            match stage {
                1 => Self::Downloaded,
                2 => Self::Installing,
                _ => Self::NotDownloaded,
            }
        }
    }

    /// What Sparkle told the user driver.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Event {
        Checking,
        Found {
            version: String,
            description: Option<String>,
            date: Option<String>,
            user_initiated: bool,
            got: Got,
        },
        NotFound,
        /// Sparkle gave up: the error and its underlying errors, outermost first. Sparkle's own
        /// text goes to the log only (T66).
        Error {
            chain: Vec<Cause>,
        },
        Downloading,
        Expected(u64),
        Received(u64),
        Extracting,
        Ready,
        Installing {
            terminated: bool,
        },
        Dismissed,
        InFocus,
    }

    /// What the app does after an event.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum Effect {
        None,
        /// Bring Settings › Updates forward (an update found by a background check).
        Show,
        /// Stop the Daemon, record the live Profiles, then let Sparkle install.
        Proceed,
        /// Sparkle waits for this app to end.
        Exit,
        /// The install failed after the Daemon was stopped: register it again and reconnect the
        /// recorded Profiles.
        Restore,
    }

    /// `SPUUserUpdateChoice`. Meanings per question (`SPUUserDriver.h`, Sparkle 2.10.1): on a found
    /// update Skip skips the version for good; Dismiss of an armed update (found while installing,
    /// or the ready question) still installs it when the app ends, under a live Daemon (B12), and
    /// Skip there cancels the install without skipping the version.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum Choice {
        Skip = 0,
        Install = 1,
        Dismiss = 2,
    }

    /// What Install and Relaunch does now.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum Approve {
        Nothing,
        /// Answer the found update with Install: Sparkle downloads, then asks again (Ready).
        Download,
        /// Downloaded already: stop the Daemon, then answer Install.
        Proceed,
    }

    /// The question Sparkle waits on.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum Question {
        Found(Got),
        Ready,
    }

    impl Question {
        /// "Not now": never an install at quit, never a version skipped for good when avoidable.
        fn not_now(self) -> Choice {
            match self {
                Self::Found(Got::NotDownloaded | Got::Downloaded) => Choice::Dismiss,
                Self::Found(Got::Installing) | Self::Ready => Choice::Skip,
            }
        }

        /// Sparkle installs it when the app ends.
        fn armed(self) -> bool {
            matches!(self, Self::Found(Got::Installing) | Self::Ready)
        }
    }

    #[derive(Debug)]
    pub struct Tracker {
        stage: Stage,
        version: String,
        approved: bool,
        question: Option<Question>,
    }

    impl Tracker {
        pub fn new(stage: Stage) -> Self {
            Self {
                stage,
                version: String::new(),
                approved: false,
                question: None,
            }
        }

        pub fn stage(&self) -> &Stage {
            &self.stage
        }

        pub fn off(&self) -> bool {
            matches!(self.stage, Stage::Off { .. })
        }

        /// The Daemon is stopping or stopped for an install.
        fn past_stop(&self) -> bool {
            matches!(self.stage, Stage::Stopping | Stage::Installing)
        }

        pub fn on(&mut self, e: Event) -> Effect {
            if self.off() {
                return Effect::None;
            }
            match e {
                Event::Checking => self.stage = Stage::Checking,
                Event::Found {
                    version,
                    description,
                    date,
                    user_initiated,
                    got,
                } => {
                    self.version.clone_from(&version);
                    self.approved = false;
                    self.question = Some(Question::Found(got));
                    self.stage = if got == Got::NotDownloaded {
                        Stage::Available {
                            version,
                            notes: description.as_deref().map(notes_of).unwrap_or_default(),
                            date,
                        }
                    } else {
                        Stage::Ready { version }
                    };
                    if !user_initiated {
                        return Effect::Show;
                    }
                }
                Event::NotFound => self.stage = Stage::UpToDate,
                Event::Error { chain } => {
                    let restore = self.past_stop();
                    let words = Problem::of(&chain, &self.stage).words();
                    self.approved = false;
                    self.question = None;
                    if restore {
                        self.stage = Stage::Failed {
                            why: format!("{words} {RESTORED}"),
                        };
                        return Effect::Restore;
                    }
                    self.stage = Stage::Failed { why: words.into() };
                }
                Event::Downloading => self.stage = Stage::Downloading { got: 0, total: 0 },
                Event::Expected(n) => {
                    if let Stage::Downloading { total, .. } = &mut self.stage {
                        *total = n;
                    }
                }
                Event::Received(n) => {
                    if let Stage::Downloading { got, .. } = &mut self.stage {
                        *got = got.saturating_add(n);
                    }
                }
                Event::Extracting => self.stage = Stage::Extracting,
                Event::Ready => {
                    self.question = Some(Question::Ready);
                    if self.approved {
                        self.stage = Stage::Stopping;
                        return Effect::Proceed;
                    }
                    self.stage = Stage::Ready {
                        version: self.version.clone(),
                    };
                    return Effect::Show;
                }
                Event::Installing { terminated } => {
                    self.stage = Stage::Installing;
                    self.question = None;
                    if !terminated {
                        return Effect::Exit;
                    }
                }
                Event::Dismissed => {
                    // Never a Restore: Sparkle may dismiss while its install goes on at our exit.
                    self.question = None;
                    // The answer of a finished check stays on the page; a question that went away doesn't.
                    if !matches!(self.stage, Stage::UpToDate | Stage::Failed { .. })
                        && !self.past_stop()
                    {
                        self.stage = Stage::Idle;
                    }
                    self.approved = false;
                }
                Event::InFocus => return Effect::Show,
            }
            Effect::None
        }

        /// Install and Relaunch.
        pub fn approve(&mut self) -> Approve {
            match self.stage {
                Stage::Available { .. } => {
                    self.approved = true;
                    Approve::Download
                }
                Stage::Ready { .. } => {
                    self.approved = true;
                    self.stage = Stage::Stopping;
                    Approve::Proceed
                }
                _ => Approve::Nothing,
            }
        }

        /// Later: the answer for Sparkle's open question, if one is open.
        pub fn later(&mut self) -> Option<Choice> {
            if !matches!(self.stage, Stage::Available { .. } | Stage::Ready { .. }) {
                return None;
            }
            let c = self.question.take()?.not_now();
            self.stage = Stage::Idle;
            self.approved = false;
            Some(c)
        }

        /// The Daemon could not be stopped: nothing is installed. The answer for Sparkle.
        pub fn stop_failed(&mut self, why: &str) -> Choice {
            self.approved = false;
            self.stage = Stage::Failed {
                why: format!("{} The update was not installed.", clean(why)),
            };
            self.question.take().map_or(Choice::Skip, Question::not_now)
        }

        /// The app ends without an install the user started: an armed update must not install at
        /// quit under a live Daemon (B12). The answer to send first, if any.
        pub fn quit(&mut self) -> Option<Choice> {
            if self.past_stop() {
                return None;
            }
            self.question.take_if(|q| q.armed()).map(Question::not_now)
        }
    }

    /// After an install that failed once the Daemon was stopped (Effect::Restore).
    pub const RESTORED: &str = "The Daemon is starting again, and Tunnels that were up reconnect.";

    /// What went wrong, as the user can act on it (T66: never Sparkle's own words).
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum Problem {
        Check,
        Download,
        Unpack,
        Signature,
        Install,
        NeedsAdmin,
        NoPermission,
        Cancelled,
        /// Run from a disk image or a translocated copy.
        Location,
        Setup,
        Other,
    }

    /// One error of the chain Sparkle reports (`NSUnderlyingErrorKey`).
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum Cause {
        /// An `SUError` (`SUSparkleErrorDomain`).
        Sparkle(isize),
        /// `NSCocoaErrorDomain` `NSFileWriteNoPermissionError`.
        NoWrite,
        Other,
    }

    impl Problem {
        /// `SUError`s of Sparkle 2.10.1 `SUErrors.h`. The outer code names the phase only:
        /// `SPUInstallerDriver` reports a bad signature as `SUInstallationError` over an
        /// installer error over `SUValidationError` (T66 run), so the causes come first. No
        /// Sparkle code, or an unknown one: by the stage the error came in.
        pub fn of(chain: &[Cause], stage: &Stage) -> Self {
            let codes = || {
                chain.iter().filter_map(|c| match c {
                    Cause::Sparkle(n) => Some(*n),
                    _ => None,
                })
            };
            if codes().any(|n| matches!(n, 2 | 3001 | 3002 | 4009)) {
                return Self::Signature;
            }
            if chain.contains(&Cause::NoWrite) || codes().any(|n| n == 4012) {
                return Self::NoPermission;
            }
            let top = match chain.first() {
                Some(Cause::Sparkle(n)) => Some(*n),
                _ => None,
            };
            match top {
                Some(1 | 3..=7) => Self::Setup,
                Some(1000 | 1002 | 1004) => Self::Check,
                Some(1003 | 1005) => Self::Location,
                Some(2000 | 2001) => Self::Download,
                Some(3000) => Self::Unpack,
                Some(4001 | 4008) => Self::NeedsAdmin,
                Some(4007) => Self::Cancelled,
                Some(4012) => Self::NoPermission,
                Some(4000 | 4002..=4006 | 4010 | 4011) => Self::Install,
                _ => match stage {
                    Stage::Checking => Self::Check,
                    Stage::Downloading { .. } => Self::Download,
                    Stage::Extracting => Self::Unpack,
                    Stage::Stopping | Stage::Installing => Self::Install,
                    _ => Self::Other,
                },
            }
        }

        pub fn words(self) -> &'static str {
            match self {
                Self::Check => {
                    "Tunnelkeeper could not check for updates. Check your internet connection, then click Check Now."
                }
                Self::Download => {
                    "The update could not be downloaded. Check your internet connection, then click Check Now."
                }
                Self::Unpack => {
                    "The downloaded update could not be opened. Click Check Now to download it again."
                }
                Self::Signature => {
                    "The downloaded update failed the signature check, so Tunnelkeeper did not install it. Your copy is unchanged. If this happens again, please report it."
                }
                Self::Install => "The update could not be installed.",
                Self::NeedsAdmin => {
                    "The update needs an administrator's approval to install, and it was not given."
                }
                Self::NoPermission => {
                    "Your account cannot replace Tunnelkeeper in its folder. Ask an administrator to update it."
                }
                Self::Cancelled => "The install was cancelled.",
                Self::Location => {
                    "Tunnelkeeper can update itself only from the Applications folder. Move it there, then open it again."
                }
                Self::Setup => {
                    "This copy of Tunnelkeeper cannot update itself. Download the current version from GitHub."
                }
                Self::Other => {
                    "Something went wrong with the update. Try again later with Check Now."
                }
            }
        }
    }

    /// Run detached when the app quits for an install (B55): Sparkle does not reopen the app
    /// when its swap fails after the quit, which would leave the Daemon unregistered and the
    /// Tunnels down. Waits while this app's installer runs (never opens the app under an install
    /// still going, B12; gives up after 30 min), gives Sparkle's own relaunch 10 s, then opens
    /// the app if none of this user's GUIs runs: its start registers the Daemon and reconnects
    /// the recorded Profiles. `$1`: installer pattern (`pgrep -f`), `$2`: the app bundle.
    pub const WATCHDOG: &str = r#"uid=$(id -u)
n=0
while pgrep -f -- "$1" >/dev/null; do
  n=$((n + 1))
  [ "$n" -ge 900 ] && exit 0
  sleep 2
done
sleep 10
pgrep -x -U "$uid" tunnelkeeper-gui >/dev/null || exec open "$2"
"#;

    /// `sh -c WATCHDOG` arguments for this app: Sparkle's installer runs as
    /// `…/Sparkle.framework/Versions/B/Autoupdate <bundle id> <home> <user>` (T66 run).
    pub fn watchdog_args(app: &Path, bundle_id: &str) -> Vec<String> {
        let id = bundle_id.replace('.', "\\.");
        vec![
            "-c".into(),
            WATCHDOG.into(),
            "tunnelkeeper-update-watchdog".into(),
            format!("/Autoupdate {id}( |$)"),
            app.to_string_lossy().into_owned(),
        ]
    }

    /// The warning above Install and Relaunch; None when no Tunnel is live.
    pub fn warning(live: &[LiveTunnel]) -> Option<String> {
        if live.is_empty() {
            return None;
        }
        let connected: Vec<&str> = live
            .iter()
            .filter(|t| t.connected)
            .map(|t| t.profile.as_str())
            .collect();
        let connecting: Vec<&str> = live
            .iter()
            .filter(|t| !t.connected)
            .map(|t| t.profile.as_str())
            .collect();
        let again_one = "If it asks for a code or a sign-in, you will be asked again.";
        let again_many = "If one asks for a code or a sign-in, you will be asked again.";
        let msg = match (connected.as_slice(), connecting.as_slice()) {
            ([], []) => return None,
            ([one], []) => format!(
                "1 Tunnel is connected ({one}). It goes down during the update and reconnects after. {again_one}"
            ),
            (many, []) => format!(
                "{} Tunnels are connected ({}). They go down during the update and reconnect after. {again_many}",
                many.len(),
                many.join(", ")
            ),
            ([], [one]) => format!(
                "1 Tunnel is still connecting ({one}). It goes down during the update and reconnects after. {again_one}"
            ),
            ([], many) => format!(
                "{} Tunnels are still connecting ({}). They go down during the update and reconnect after. {again_many}",
                many.len(),
                many.join(", ")
            ),
            (c, s) => format!(
                "{} Tunnels are active (connected: {}; still connecting: {}). They go down during the update and reconnect after. {again_many}",
                live.len(),
                c.join(", "),
                s.join(", ")
            ),
        };
        Some(msg)
    }

    /// The release notes as plain lines: `<li>` items, else the text's lines. Never markup (the page
    /// shows text only).
    pub fn notes_of(desc: &str) -> Vec<String> {
        let lines: Vec<String> = if desc.contains("<li") {
            desc.split("<li")
                .skip(1)
                .map(|part| {
                    let body = part.split_once('>').map_or("", |(_, b)| b);
                    let body = body.split("</li").next().unwrap_or(body);
                    text_of(body)
                })
                .collect()
        } else {
            let s = desc
                .replace("<br>", "\n")
                .replace("<br/>", "\n")
                .replace("<br />", "\n")
                .replace("</p>", "\n");
            text_of(&s)
                .lines()
                .map(|l| {
                    l.trim()
                        .trim_start_matches(['-', '*', '•'])
                        .trim()
                        .to_owned()
                })
                .collect()
        };
        lines
            .into_iter()
            .map(|l| clean(l.split_whitespace().collect::<Vec<_>>().join(" ").as_str()))
            .filter(|l| !l.is_empty())
            .take(NOTES_MAX)
            .collect()
    }

    /// Tags dropped, the common entities decoded.
    fn text_of(html: &str) -> String {
        let mut out = String::with_capacity(html.len());
        let mut in_tag = false;
        for c in html.chars() {
            match c {
                '<' => in_tag = true,
                '>' if in_tag => in_tag = false,
                _ if !in_tag => out.push(c),
                _ => {}
            }
        }
        out.replace("&lt;", "<")
            .replace("&gt;", ">")
            .replace("&quot;", "\"")
            .replace("&#39;", "'")
            .replace("&nbsp;", " ")
            .replace("&amp;", "&")
    }

    /// The feed Sparkle may use: https, with a host and no credentials. `local_http`: test builds
    /// (feature `test-feed`) may also use http on this machine.
    pub fn feed_ok(feed: &str, local_http: bool) -> bool {
        let Ok(u) = url::Url::parse(feed) else {
            return false;
        };
        if u.host_str().is_none_or(str::is_empty)
            || !u.username().is_empty()
            || u.password().is_some()
        {
            return false;
        }
        match u.scheme() {
            "https" => true,
            "http" => local_http && matches!(u.host_str(), Some("localhost" | "127.0.0.1")),
            _ => false,
        }
    }

    /// An EdDSA (ed25519) public key as Sparkle reads it: 32 bytes, base64.
    pub fn key_ok(key: &str) -> bool {
        use base64::Engine as _;
        base64::engine::general_purpose::STANDARD
            .decode(key.trim())
            .is_ok_and(|k| k.len() == 32)
    }

    /// Writes the Profiles to reconnect; none = no file.
    pub fn record(dir: &Path, live: &[String]) -> std::io::Result<()> {
        let f = dir.join(RECONNECT);
        if live.is_empty() {
            return match std::fs::remove_file(&f) {
                Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e),
                _ => Ok(()),
            };
        }
        std::fs::create_dir_all(dir)?;
        let tmp = dir.join(format!("{RECONNECT}.tmp"));
        std::fs::write(&tmp, live.join("\n") + "\n")?;
        std::fs::rename(tmp, f)
    }
}
#[cfg(any(target_os = "macos", test))]
pub use sparkle_model::*;

/// Where a Linux copy came from, and the release notice.
#[cfg(any(target_os = "linux", test))]
mod release {
    use std::path::Path;

    use serde::{Deserialize, Serialize};

    use crate::model::Note;

    /// In the app data dir: the last release check.
    pub const RELEASE_CHECK: &str = "release-check.json";

    /// Where this copy came from (Linux).
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum Source {
        Apt,
        Aur,
        Other,
    }

    /// By a file only that package installs, never the package manager's own database (lintian
    /// `uses-dpkg-database-directly`): the .deb's copyright, the AUR package's licence dir.
    pub fn source(exists: impl Fn(&Path) -> bool) -> Source {
        if exists(Path::new("/usr/share/doc/tunnelkeeper-gui/copyright")) {
            Source::Apt
        } else if exists(Path::new("/usr/share/licenses/tunnelkeeper-gui-bin")) {
            Source::Aur
        } else {
            Source::Other
        }
    }

    /// What Settings › Updates says on Linux.
    #[derive(Debug, Clone, PartialEq, Eq, Serialize)]
    pub struct How {
        pub from: String,
        pub lead: String,
        /// Empty: nothing to copy.
        pub command: String,
    }

    pub fn how(s: Source) -> How {
        match s {
            Source::Apt => How {
                from: "Installed from apt (noomz.github.io/tunnelkeeper)".into(),
                lead: "Updates come with your other system updates:".into(),
                command: "sudo apt update && sudo apt upgrade".into(),
            },
            Source::Aur => How {
                from: "Installed from the AUR (tunnelkeeper-bin, tunnelkeeper-gui-bin)".into(),
                lead: "Update both packages with your AUR helper, for example:".into(),
                command: "yay -Syu tunnelkeeper-bin tunnelkeeper-gui-bin".into(),
            },
            Source::Other => How {
                from: "Not installed from a package".into(),
                lead: "Update the copy you built, then build it again.".into(),
                command: String::new(),
            },
        }
    }

    /// `v1.2.3` → `1.2.3`; anything else (engine bundles, odd tags) → None.
    pub fn tag_version(tag: &str) -> Option<String> {
        let v = tag.strip_prefix('v')?;
        let ok = !v.is_empty()
            && v.split('.').count() <= 4
            && v.split('.')
                .all(|p| !p.is_empty() && p.len() <= 9 && p.bytes().all(|b| b.is_ascii_digit()));
        ok.then(|| v.to_owned())
    }

    fn parts(v: &str) -> Option<Vec<u64>> {
        v.split('.').map(|p| p.parse().ok()).collect()
    }

    /// `candidate` is a later version than `mine` (numeric, dot by dot; missing parts are 0).
    pub fn newer(candidate: &str, mine: &str) -> bool {
        let (Some(mut a), Some(mut b)) = (parts(candidate), parts(mine)) else {
            return false;
        };
        let n = a.len().max(b.len());
        a.resize(n, 0);
        b.resize(n, 0);
        a > b
    }

    pub const DAY: u64 = 86_400;

    /// The last release check (Linux), in the app data dir.
    #[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
    #[serde(default)]
    pub struct ReleaseCheck {
        /// Unix seconds of the last check, answered or not.
        pub at: u64,
        pub latest: Option<String>,
        /// The version a notice was posted for.
        pub notified: Option<String>,
    }

    impl ReleaseCheck {
        pub fn load(dir: &Path) -> Self {
            std::fs::read(dir.join(RELEASE_CHECK))
                .ok()
                .and_then(|b| serde_json::from_slice(&b).ok())
                .unwrap_or_default()
        }

        pub fn save(&self, dir: &Path) -> std::io::Result<()> {
            std::fs::create_dir_all(dir)?;
            let tmp = dir.join(format!("{RELEASE_CHECK}.tmp"));
            std::fs::write(&tmp, serde_json::to_vec(self).unwrap_or_default())?;
            std::fs::rename(tmp, dir.join(RELEASE_CHECK))
        }

        /// A day since the last check (a clock set back counts as due).
        pub fn due(&self, now: u64) -> bool {
            now < self.at || now - self.at >= DAY
        }

        /// After a check (`latest` None = no answer): the version to post a notice for, once each.
        pub fn checked(&mut self, now: u64, latest: Option<String>, mine: &str) -> Option<String> {
            self.at = now;
            let v = latest?;
            self.latest = Some(v.clone());
            (newer(&v, mine) && self.notified.as_deref() != Some(v.as_str())).then(|| {
                self.notified = Some(v.clone());
                v
            })
        }

        /// A newer release seen by the last check.
        pub fn newer_than(&self, mine: &str) -> Option<&str> {
            self.latest.as_deref().filter(|v| newer(v, mine))
        }
    }

    /// The notice for a new release.
    pub fn notice(version: &str, h: &How) -> Note {
        let text = if h.command.is_empty() {
            h.lead.clone()
        } else {
            format!("{} {}", h.lead, h.command)
        };
        Note::Release(version.to_owned(), text)
    }

    /// `tag_name` of GitHub's latest-release JSON, as a version.
    pub fn latest_of(json: &[u8]) -> Option<String> {
        let v: serde_json::Value = serde_json::from_slice(json).ok()?;
        tag_version(v.get("tag_name")?.as_str()?)
    }
}
#[cfg(any(target_os = "linux", test))]
pub use release::*;

// ---- the app ----

/// Settings › Updates commands, and the OS sides (Tauri).
pub mod app {
    use std::sync::atomic::{AtomicBool, Ordering};

    use serde::Serialize;
    use tauri::AppHandle;
    #[cfg(target_os = "macos")]
    use tauri::Manager;
    use tokio::sync::oneshot;

    use super::*;
    use crate::agent::Cmd;
    use crate::windows;

    /// Set once an install is under way: Sparkle ends the app then (main's exit guard).
    static EXITING: AtomicBool = AtomicBool::new(false);

    pub fn exiting() -> bool {
        EXITING.load(Ordering::SeqCst)
    }

    #[cfg(target_os = "macos")]
    #[derive(Serialize)]
    pub struct View {
        os: &'static str,
        version: String,
        stage: Stage,
        auto: Option<bool>,
        /// Last check, Unix seconds.
        last_check: Option<f64>,
        /// Above Install and Relaunch, when Tunnels are up.
        warning: Option<String>,
    }

    #[cfg(not(target_os = "macos"))]
    #[derive(Serialize)]
    pub struct View {
        os: &'static str,
        version: String,
        /// Last check, Unix seconds.
        last_check: Option<f64>,
        how: How,
        /// The release notice switch.
        notice: bool,
        /// A newer release seen by the last check.
        latest: Option<String>,
    }

    #[cfg_attr(not(target_os = "macos"), allow(dead_code))]
    async fn live(app: &AppHandle) -> Vec<String> {
        let (tx, rx) = oneshot::channel();
        windows::send(app, Cmd::LiveProfiles(tx));
        rx.await.unwrap_or_default()
    }

    #[cfg_attr(not(target_os = "macos"), allow(dead_code))]
    async fn live_tunnels(app: &AppHandle) -> Vec<crate::agent::LiveTunnel> {
        let (tx, rx) = oneshot::channel();
        windows::send(app, Cmd::LiveTunnels(tx));
        rx.await.unwrap_or_default()
    }

    #[tauri::command]
    pub async fn updates_view(app: AppHandle) -> Result<View, ()> {
        let version = app.package_info().version.to_string();
        #[cfg(target_os = "macos")]
        {
            let stage = mac::lock(&app.state::<mac::Updates>().tracker)
                .stage()
                .clone();
            let (tx, rx) = oneshot::channel();
            let _ = app.run_on_main_thread(move || {
                let _ = tx.send(crate::macos_webview::sparkle::settings());
            });
            let s = rx.await.ok().flatten();
            let warning = if matches!(stage, Stage::Available { .. } | Stage::Ready { .. }) {
                warning(&live_tunnels(&app).await)
            } else {
                None
            };
            Ok(View {
                os: "macos",
                version,
                stage,
                auto: s.map(|s| s.0),
                last_check: s.and_then(|s| s.1),
                warning,
            })
        }
        #[cfg(not(target_os = "macos"))]
        {
            let rc = windows::data_dir(&app)
                .map(|d| ReleaseCheck::load(&d))
                .unwrap_or_default();
            #[allow(clippy::cast_precision_loss)]
            let last_check = (rc.at > 0).then_some(rc.at as f64);
            Ok(View {
                os: "linux",
                last_check,
                how: how(linux::source_here()),
                notice: windows::prefs(&app).new_version,
                latest: rc.newer_than(&version).map(str::to_owned),
                version,
            })
        }
    }

    /// macOS: automatic checks on or off (Sparkle keeps the choice).
    #[tauri::command]
    pub fn updates_set(app: AppHandle, on: bool) {
        #[cfg(target_os = "macos")]
        let _ = app.run_on_main_thread(move || crate::macos_webview::sparkle::set_auto(on));
        #[cfg(not(target_os = "macos"))]
        let _ = (app, on);
    }

    /// Check Now.
    #[tauri::command]
    pub fn updates_check(app: AppHandle) {
        #[cfg(target_os = "macos")]
        let _ = app.run_on_main_thread(crate::macos_webview::sparkle::check_now);
        #[cfg(not(target_os = "macos"))]
        let _ = app;
    }

    /// Install and Relaunch.
    #[tauri::command]
    pub fn updates_install(app: AppHandle) {
        #[cfg(target_os = "macos")]
        {
            let a = mac::lock(&app.state::<mac::Updates>().tracker).approve();
            match a {
                Approve::Download => mac::reply(&app, Choice::Install),
                Approve::Proceed => mac::proceed(&app),
                Approve::Nothing => {}
            }
        }
        #[cfg(not(target_os = "macos"))]
        let _ = app;
    }

    /// Later.
    #[tauri::command]
    pub fn updates_later(app: AppHandle) {
        #[cfg(target_os = "macos")]
        {
            let c = mac::lock(&app.state::<mac::Updates>().tracker).later();
            if let Some(c) = c {
                mac::reply(&app, c);
            }
        }
        #[cfg(not(target_os = "macos"))]
        let _ = app;
    }

    #[cfg(target_os = "macos")]
    pub use mac::{before_exit, start};

    /// Nothing installs at quit on Linux.
    #[cfg(not(target_os = "macos"))]
    pub fn before_exit(_app: &AppHandle) {}

    #[cfg(target_os = "macos")]
    mod mac {
        use std::path::PathBuf;
        use std::sync::{Mutex, MutexGuard};

        use super::*;
        use crate::macos_webview::sparkle;

        /// Tauri state.
        pub struct Updates {
            pub tracker: Mutex<Tracker>,
            socket: PathBuf,
        }

        pub fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
            m.lock().unwrap_or_else(|p| p.into_inner())
        }

        /// At app start, on the main thread.
        pub fn start(app: &AppHandle, socket: PathBuf) {
            app.manage(Updates {
                tracker: Mutex::new(Tracker::new(Stage::Idle)),
                socket,
            });
            let h = app.clone();
            let r = sparkle::start(
                cfg!(feature = "test-feed"),
                Box::new(move |e| on_event(&h, e)),
            );
            if let Err(why) = r {
                eprintln!("updates: {why}");
                *lock(&app.state::<Updates>().tracker) = Tracker::new(Stage::Off { why });
            }
            // Test builds (T64): Settings › Updates at start, and a check, without clicks.
            #[cfg(feature = "test-feed")]
            if std::env::var_os("TUNNELKEEPER_TEST_UPDATES").is_some() {
                windows::open_settings_at(app, "updates");
                sparkle::check_now();
            }
        }

        /// From Sparkle, on the main thread.
        fn on_event(app: &AppHandle, e: Event) {
            let effect = lock(&app.state::<Updates>().tracker).on(e);
            match effect {
                Effect::None => {}
                Effect::Show => windows::open_settings_at(app, "updates"),
                Effect::Proceed => proceed(app),
                Effect::Exit => {
                    EXITING.store(true, Ordering::SeqCst);
                    watchdog(app);
                    app.exit(0);
                }
                Effect::Restore => restore(app),
            }
        }

        /// B55: reopens the app if the install fails after it quit.
        fn watchdog(app: &AppHandle) {
            use std::os::unix::process::CommandExt as _;
            let Some(bundle) = crate::lifecycle::state(app).bundle().map(Path::to_path_buf) else {
                return;
            };
            let r = std::process::Command::new("/bin/sh")
                .args(watchdog_args(&bundle, &app.config().identifier))
                .stdin(std::process::Stdio::null())
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .process_group(0)
                .spawn();
            if let Err(e) = r {
                eprintln!("updates: watchdog: {e}");
            }
        }

        /// The install did not happen after the Daemon stop: the Daemon comes back, and so do
        /// the Tunnels that were up.
        fn restore(app: &AppHandle) {
            EXITING.store(false, Ordering::SeqCst);
            let app = app.clone();
            std::thread::spawn(move || {
                crate::lifecycle::state(&app).register();
                if let Some(d) = windows::data_dir(&app) {
                    let v = take(&d);
                    if !v.is_empty() {
                        windows::send(&app, Cmd::ReconnectAfter(v));
                    }
                }
            });
        }

        /// The app is ending (main thread): an armed update is cancelled first (B12).
        pub fn before_exit(app: &AppHandle) {
            if exiting() {
                return;
            }
            let c = app
                .try_state::<Updates>()
                .and_then(|st| lock(&st.tracker).quit());
            if let Some(c) = c {
                sparkle::reply(c);
            }
        }

        pub fn reply(app: &AppHandle, c: Choice) {
            let _ = app.run_on_main_thread(move || sparkle::reply(c));
        }

        /// The user approved and the update is ready: record the live Profiles, stop the Daemon
        /// (V38), then let Sparkle install. A stop that fails installs nothing (never Dismiss of
        /// an armed update: it would install at quit, B12) and registers the Daemon again.
        pub fn proceed(app: &AppHandle) {
            let app = app.clone();
            std::thread::spawn(move || {
                let live = tauri::async_runtime::block_on(live(&app));
                let dir = windows::data_dir(&app);
                if let Some(d) = &dir
                    && let Err(e) = record(d, &live)
                {
                    eprintln!("updates: reconnect list not kept: {e}");
                }
                let st = app.state::<Updates>();
                let choice = match crate::lifecycle::stop_daemon(&st.socket) {
                    Ok(()) => {
                        EXITING.store(true, Ordering::SeqCst);
                        Choice::Install
                    }
                    Err(why) => {
                        eprintln!("updates: {why}");
                        if let Some(d) = &dir {
                            let _ = take(d);
                        }
                        crate::lifecycle::state(&app).register();
                        lock(&st.tracker).stop_failed(&why)
                    }
                };
                reply(&app, choice);
            });
        }
    }
}

/// Linux: where this copy came from, and the once-a-day release check.
#[cfg(target_os = "linux")]
pub mod linux {
    use std::time::Duration;

    use tauri::AppHandle;

    use super::*;
    use crate::agent::Cmd;
    use crate::windows;

    const LATEST: &str = "https://api.github.com/repos/noomz/tunnelkeeper/releases/latest";

    pub fn source_here() -> Source {
        source(Path::exists)
    }

    async fn latest() -> Result<Option<String>, String> {
        // System OpenSSL (Cargo.toml): reqwest also carries rustls for the Gateway requests of
        // browser SAML (T46), so the backend is named here, not left to reqwest's default.
        let c = reqwest::Client::builder()
            .tls_backend_native()
            .user_agent("tunnelkeeper-gui")
            .timeout(Duration::from_secs(20))
            .build()
            .map_err(|e| e.to_string())?;
        let r = c
            .get(LATEST)
            .header("Accept", "application/vnd.github+json")
            .send()
            .await
            .map_err(|e| e.to_string())?;
        if !r.status().is_success() {
            return Err(format!("HTTP {}", r.status()));
        }
        let body = r.bytes().await.map_err(|e| e.to_string())?;
        Ok(latest_of(&body))
    }

    fn now() -> u64 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_secs())
    }

    /// While the switch is on: GitHub's latest release at most once a day (answered or not),
    /// and one notice per newer version.
    pub fn spawn(app: AppHandle) {
        tauri::async_runtime::spawn(async move {
            loop {
                if windows::prefs(&app).new_version
                    && let Some(dir) = windows::data_dir(&app)
                {
                    let mut rc = ReleaseCheck::load(&dir);
                    let t = now();
                    if rc.due(t) {
                        let found = latest().await.unwrap_or_else(|e| {
                            eprintln!("release check: {e}");
                            None
                        });
                        let mine = app.package_info().version.to_string();
                        if let Some(v) = rc.checked(t, found, &mine) {
                            windows::send(&app, Cmd::Notify(notice(&v, &how(source_here()))));
                        }
                        if let Err(e) = rc.save(&dir) {
                            eprintln!("release check: {e}");
                        }
                    }
                }
                tokio::time::sleep(Duration::from_secs(3600)).await;
            }
        });
    }
}

#[cfg(test)]
mod tests;
