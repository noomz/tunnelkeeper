//! View-model (§C.gui): what the menu, icon and notifications show for a given
//! Daemon state. No Tauri types and no I/O, so L0 tests cover it on every OS.

use std::collections::{BTreeMap, BTreeSet};

use tunnelkeeper_api::Mirror;
use tunnelkeeper_api::wire::{
    FailReason, ProfileMeta, PromptInfo, PromptKind, TunnelId, TunnelInfo, TunnelState, Warning,
};

/// Is the Daemon reachable? Judged by the socket alone (V28).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Link {
    Connecting,
    Up,
    /// Socket connect failed; the hint says what to do about it.
    Down(Option<String>),
    /// macOS: no Daemon behind the socket path; the setup guide says what to do (T33).
    NoDaemon,
}

// ---- macOS setup guide (T33) ----

/// What the menu offers while no Daemon answers on macOS. Shown only for [`Link::NoDaemon`]:
/// health is the socket alone (V28); `SMAppService` status only picks the step.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Setup {
    /// Not run from `/Applications`: the app offers to move itself.
    Move,
    /// Not registered from this bundle (never, or from another path).
    Register,
    /// Registered; waits for the user in System Settings → Login Items.
    Approve,
    /// Registered from here and approved as far as macOS says, yet no socket.
    Repair,
    /// The last register attempt failed with this message.
    Failed(String),
}

/// `SMAppService` daemon status, as far as the guide needs it.
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Service {
    /// `NotRegistered` or `NotFound` (a never-registered daemon reports the latter).
    Absent,
    Enabled,
    RequiresApproval,
    Unknown,
}

/// What the guide reads. Gathered by the macOS side, decided here.
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Facts {
    pub in_applications: bool,
    /// The recorded register path equals this bundle.
    pub registered_here: bool,
    pub service: Service,
    /// The last `register` error of this run, as (code, message).
    pub register_error: Option<(isize, String)>,
}

/// `register` error 1 (EPERM) = the item was left disallowed in Login Items (§C.gui).
const REGISTER_DISALLOWED: isize = 1;

#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
pub fn guide(f: &Facts) -> Setup {
    if !f.in_applications {
        return Setup::Move;
    }
    match &f.register_error {
        Some((REGISTER_DISALLOWED, _)) => return Setup::Approve,
        Some((_, msg)) => return Setup::Failed(msg.clone()),
        None => {}
    }
    match f.service {
        Service::RequiresApproval => Setup::Approve,
        _ if !f.registered_here => Setup::Register,
        Service::Absent => Setup::Register,
        Service::Enabled | Service::Unknown => Setup::Repair,
    }
}

fn setup_rows(s: &Setup) -> Vec<Row> {
    let text = |t: &str| Row::Text(t.into());
    match s {
        Setup::Move => vec![
            text("Tunnelkeeper runs only from the Applications folder."),
            Row::Item("Move to Applications…".into(), Click::MoveToApplications),
        ],
        Setup::Register => vec![
            text("One-time setup: the Daemon runs in the background and keeps your Tunnels up."),
            Row::Item("Set Up the Daemon…".into(), Click::Register),
        ],
        Setup::Approve => vec![
            text(
                "Almost done: turn on Tunnelkeeper in System Settings → General → Login Items & Extensions.",
            ),
            Row::Item("Open Login Items…".into(), Click::OpenLoginItems),
        ],
        Setup::Repair => vec![
            text("The Daemon is set up but does not answer."),
            Row::Item("Repair (Set Up Again)".into(), Click::Register),
            Row::Item("Open Login Items…".into(), Click::OpenLoginItems),
        ],
        Setup::Failed(msg) => vec![
            Row::Text(format!("Set up failed: {}", clean(msg))),
            Row::Item("Try again".into(), Click::Register),
        ],
    }
}

/// macOS-only menu parts. Default = none (Linux).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Extras {
    /// Asked only while the link is [`Link::NoDaemon`].
    pub setup: Option<Setup>,
    pub install_cli: bool,
}

// ---- icon ----

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Icon {
    Idle,
    Connecting,
    Up,
    NeedsInput,
}

pub fn icon(link: &Link, m: Option<&Mirror>) -> Icon {
    let (Link::Up, Some(m)) = (link, m) else {
        return Icon::Idle;
    };
    use TunnelState as S;
    let any = |f: fn(S) -> bool| m.tunnels().any(|t| f(t.state));
    if m.prompts().next().is_some() || any(|s| s == S::NeedsInput) {
        Icon::NeedsInput
    } else if any(|s| {
        matches!(
            s,
            S::Connecting | S::Configuring | S::Reauth | S::Reconnecting | S::Disconnecting
        )
    }) {
        Icon::Connecting
    } else if any(|s| s == S::Up) {
        Icon::Up
    } else {
        Icon::Idle
    }
}

// ---- menu ----

/// What a menu click asks for. The id string carries it through Tauri.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Click {
    Connect(String),
    Disconnect(TunnelId),
    /// The status window of a Profile's Tunnel (T55).
    Status(String),
    DisconnectAll,
    Prompt(String),
    Forget(String),
    StartAtLogin,
    About,
    Quit,
    /// macOS setup guide (T33).
    MoveToApplications,
    Register,
    OpenLoginItems,
    InstallCli,
}

impl Click {
    pub fn id(&self) -> String {
        match self {
            Self::Connect(p) => format!("connect:{p}"),
            Self::Disconnect(t) => format!("disconnect:{}", t.0),
            Self::Status(p) => format!("status:{p}"),
            Self::DisconnectAll => "disconnect-all".into(),
            Self::Prompt(p) => format!("prompt:{p}"),
            Self::Forget(p) => format!("forget:{p}"),
            Self::StartAtLogin => "login".into(),
            Self::About => "about".into(),
            Self::Quit => "quit".into(),
            Self::MoveToApplications => "move".into(),
            Self::Register => "register".into(),
            Self::OpenLoginItems => "login-items".into(),
            Self::InstallCli => "install-cli".into(),
        }
    }

    pub fn parse(id: &str) -> Option<Self> {
        match id {
            "login" => return Some(Self::StartAtLogin),
            "about" => return Some(Self::About),
            "quit" => return Some(Self::Quit),
            "move" => return Some(Self::MoveToApplications),
            "register" => return Some(Self::Register),
            "login-items" => return Some(Self::OpenLoginItems),
            "install-cli" => return Some(Self::InstallCli),
            "disconnect-all" => return Some(Self::DisconnectAll),
            _ => {}
        }
        let (kind, arg) = id.split_once(':')?;
        Some(match kind {
            "connect" => Self::Connect(arg.into()),
            "disconnect" => Self::Disconnect(TunnelId(arg.into())),
            "status" => Self::Status(arg.into()),
            "prompt" => Self::Prompt(arg.into()),
            "forget" => Self::Forget(arg.into()),
            _ => return None,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Row {
    Text(String),
    /// A Profile (or prompt) row: state dot + text; None = not clickable (T55).
    Profile(String, Dot, Option<Click>),
    Item(String, Click),
    Check(String, bool, Click),
    Sub(String, Vec<Row>),
    Separator,
}

/// The state dot of a menu row (T55).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Dot {
    Off,
    Busy,
    Up,
    Failed,
    Input,
}

/// The state as a text symbol leading a Profile row: menu item images show on neither OS.
pub fn glyph(d: Dot) -> &'static str {
    match d {
        Dot::Off => "○",
        Dot::Busy => "◐",
        Dot::Up => "●",
        Dot::Failed => "✕",
        Dot::Input => "◉",
    }
}

/// `start_at_login`: None = the OS cannot say; the row is left out. `answered`: Tunnels with a
/// prompt this GUI saw answered (their `connecting` reads "Signing in").
pub fn menu(
    link: &Link,
    m: Option<&Mirror>,
    start_at_login: Option<bool>,
    extras: &Extras,
    answered: &BTreeSet<TunnelId>,
) -> Vec<Row> {
    let mut rows = Vec::new();
    match (link, m) {
        (Link::Up, Some(m)) => rows.extend(live_rows(m, answered)),
        (Link::Down(hint), _) => {
            rows.push(Row::Text("Daemon not reachable".into()));
            rows.extend(
                hint.iter()
                    .flat_map(|h| h.lines())
                    .map(|l| Row::Text(l.trim().into())),
            );
        }
        (Link::NoDaemon, _) => {
            rows.push(Row::Text("Daemon not running".into()));
            rows.extend(extras.setup.iter().flat_map(setup_rows));
        }
        _ => rows.push(Row::Text("Connecting to the Daemon…".into())),
    }
    rows.push(Row::Separator);
    if let Some(on) = start_at_login {
        rows.push(Row::Check("Start at login".into(), on, Click::StartAtLogin));
    }
    if extras.install_cli {
        rows.push(Row::Item(
            "Install Command-Line Tool…".into(),
            Click::InstallCli,
        ));
    }
    rows.push(Row::Item("About Tunnelkeeper".into(), Click::About));
    rows.push(Row::Item("Quit Tunnelkeeper".into(), Click::Quit));
    rows
}

fn live_rows(m: &Mirror, answered: &BTreeSet<TunnelId>) -> Vec<Row> {
    let mut rows = vec![Row::Text(header(m)), Row::Separator];
    let prompts: Vec<Row> = m
        .prompts()
        .map(|p| {
            let profile = profile_of(m, &p.tunnel);
            Row::Profile(
                format!("Answer: {profile} ({})…", prompt_name(p.kind)),
                Dot::Input,
                Some(Click::Prompt(p.id.0.clone())),
            )
        })
        .collect();
    if !prompts.is_empty() {
        rows.extend(prompts);
        rows.push(Row::Separator);
    }
    let mut names: BTreeSet<&str> = m.profiles().iter().map(|p| p.name.as_str()).collect();
    // A live Tunnel outlives its deleted Profile.
    names.extend(m.tunnels().map(|t| t.profile.as_str()));
    if names.is_empty() {
        rows.push(Row::Text("No Profiles".into()));
    }
    for name in &names {
        let meta = m.profiles().iter().find(|p| p.name == *name);
        let tunnel = m.tunnels().find(|t| t.profile == *name);
        rows.push(profile_row(name, meta, tunnel, answered));
    }
    if m.tunnels()
        .any(|t| matches!(t.state, TunnelState::Up | TunnelState::Reauth))
    {
        rows.push(Row::Separator);
        rows.push(Row::Item("Disconnect All".into(), Click::DisconnectAll));
    }
    // Until the Settings window (T60) takes it over.
    let forget: Vec<Row> = m
        .profiles()
        .iter()
        .map(|p| Row::Item(p.name.clone(), Click::Forget(p.name.clone())))
        .collect();
    if !forget.is_empty() {
        rows.push(Row::Separator);
        rows.push(Row::Sub("Forget Saved Credentials".into(), forget));
    }
    rows
}

/// "Tunnelkeeper · 1 connected · 1 connecting".
fn header(m: &Mirror) -> String {
    use TunnelState as S;
    let count = |f: fn(S) -> bool| m.tunnels().filter(|t| f(t.state)).count();
    let up = count(|s| matches!(s, S::Up | S::Reauth));
    let busy = count(|s| {
        matches!(
            s,
            S::Connecting | S::NeedsInput | S::Configuring | S::Reconnecting
        )
    });
    let failed = count(|s| s == S::Failed);
    let mut parts = vec!["Tunnelkeeper".to_owned()];
    for (n, what) in [(up, "connected"), (busy, "connecting"), (failed, "failed")] {
        if n > 0 {
            parts.push(format!("{n} {what}"));
        }
    }
    parts.join(" · ")
}

/// Click: off → connect; any Tunnel → its status window, which holds the other actions.
fn profile_row(
    name: &str,
    meta: Option<&ProfileMeta>,
    t: Option<&TunnelInfo>,
    answered: &BTreeSet<TunnelId>,
) -> Row {
    let valid = meta.is_some_and(|p| p.valid);
    let Some(t) = t else {
        return if meta.is_some() && !valid {
            Row::Profile(format!("{name} · invalid Profile"), Dot::Off, None)
        } else {
            Row::Profile(name.into(), Dot::Off, Some(Click::Connect(name.into())))
        };
    };
    let mut text = format!("{name} · {}", state_text(t, answered.contains(&t.id)));
    if t.warnings.contains(&Warning::DnsUnused) {
        text.push_str(" · Gateway DNS not used");
    }
    if t.profile_outdated {
        text.push_str(" · Profile changed since connect");
    }
    let click = (t.state != TunnelState::Disconnecting).then(|| Click::Status(name.into()));
    Row::Profile(text, dot(t.state), click)
}

fn dot(s: TunnelState) -> Dot {
    use TunnelState as S;
    match s {
        S::Up | S::Reauth => Dot::Up,
        S::NeedsInput => Dot::Input,
        S::Failed => Dot::Failed,
        S::Connecting | S::Configuring | S::Reconnecting | S::Disconnecting => Dot::Busy,
    }
}

/// Menu words for a Tunnel's state; the same stages as the status window.
fn state_text(t: &TunnelInfo, answered: bool) -> String {
    match t.state {
        TunnelState::Connecting if answered => "Signing in…".into(),
        TunnelState::Connecting => "Reaching the Gateway…".into(),
        TunnelState::NeedsInput => "Waiting for you".into(),
        TunnelState::Configuring => "Setting up routes and DNS…".into(),
        TunnelState::Up => "Connected".into(),
        TunnelState::Reauth => "Signing in again…".into(),
        TunnelState::Reconnecting => match t.attempt {
            Some(n) => format!("Reconnecting (attempt {n})…"),
            None => "Reconnecting…".into(),
        },
        TunnelState::Disconnecting => "Disconnecting…".into(),
        TunnelState::Failed => capitalise(reason_text(t.reason)),
    }
}

fn capitalise(s: &str) -> String {
    let mut c = s.chars();
    c.next()
        .map(|f| f.to_uppercase().chain(c).collect())
        .unwrap_or_default()
}

pub fn reason_text(r: Option<FailReason>) -> &'static str {
    match r {
        Some(FailReason::AuthFailed) => "wrong username or password",
        Some(FailReason::AuthNeeded) => "the sign-in was not answered in time",
        Some(FailReason::EngineCrashed) => "the VPN program stopped unexpectedly",
        Some(FailReason::UnsupportedInput) => "the Gateway asked for something unsupported",
        Some(FailReason::RouteOverlap) => "routes overlap a Tunnel that is already up",
        Some(FailReason::RoutesOutsidePolicy) => "routes outside the negotiated policy",
        Some(FailReason::ReconnectExhausted) => "could not reconnect",
        None => "unknown",
    }
}

pub fn prompt_name(k: PromptKind) -> &'static str {
    match k {
        PromptKind::Password => "password",
        PromptKind::Xauth => "XAuth",
        PromptKind::Psk => "pre-shared key",
        PromptKind::Passphrase => "passphrase",
        PromptKind::Certificate => "certificate",
        PromptKind::Otp => "one-time code",
        PromptKind::Saml => "SAML login",
        PromptKind::Notice => "notice",
    }
}

pub fn profile_of(m: &Mirror, id: &TunnelId) -> String {
    m.tunnel(id)
        .map_or_else(|| id.0.clone(), |t| t.profile.clone())
}

// ---- notifications and focus ----

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Note {
    /// This GUI's Connect click (T55).
    Connecting(String),
    Up(String),
    /// A Tunnel that was up is gone without this GUI asking for it.
    Dropped(String),
    Reconnecting(String),
    Failed(String, Option<FailReason>),
    Prompt(String, PromptKind),
    /// A command this user gave was refused.
    Refused(String, String),
    /// A command this user gave was done (T33: Install CLI, macOS only).
    #[cfg_attr(not(target_os = "macos"), allow(dead_code))]
    Done(String, String),
}

impl Note {
    pub fn title(&self) -> String {
        match self {
            Self::Connecting(p) => format!("Connecting to {p}…"),
            Self::Up(p) => format!("{p} is connected"),
            Self::Dropped(p) => format!("{p} dropped"),
            Self::Reconnecting(p) => format!("{p} is reconnecting"),
            Self::Failed(p, _) => format!("{p} could not connect"),
            Self::Prompt(p, _) => format!("{p}: needs input"),
            Self::Refused(p, _) => format!("{p}: not done"),
            Self::Done(p, _) => format!("{p}: done"),
        }
    }

    /// Fixed words only: never a value, and never text the Gateway chose.
    pub fn body(&self) -> String {
        match self {
            Self::Connecting(_) => "A notification follows when it is up.".into(),
            Self::Up(_) => "Routes and DNS are in place.".into(),
            Self::Dropped(_) => "The Tunnel is gone.".into(),
            Self::Reconnecting(_) => "Trying the Gateway again.".into(),
            Self::Failed(_, r) => format!("{}.", capitalise(reason_text(*r))),
            Self::Prompt(_, k) => {
                format!("Waiting for: {}. Answer it from the menu.", prompt_name(*k))
            }
            Self::Refused(_, why) | Self::Done(_, why) => why.clone(),
        }
    }
}

/// How a notification looks: picture and, on Linux, urgency (T55).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NoteKind {
    Plain,
    Progress,
    Success,
    Failure,
}

/// A notification button; the id comes back on click.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NoteAction {
    /// The Profile's status window.
    Show,
    /// A new `connect`: only ever a click (V3).
    Retry,
}

impl NoteAction {
    pub fn id(self) -> &'static str {
        match self {
            Self::Show => "show",
            Self::Retry => "retry",
        }
    }

    pub fn parse(id: &str) -> Option<Self> {
        match id {
            "show" => Some(Self::Show),
            "retry" => Some(Self::Retry),
            _ => None,
        }
    }
}

impl Note {
    pub fn kind(&self) -> NoteKind {
        match self {
            Self::Connecting(_) | Self::Reconnecting(_) => NoteKind::Progress,
            Self::Up(_) => NoteKind::Success,
            Self::Failed(..) | Self::Dropped(_) => NoteKind::Failure,
            Self::Prompt(..) | Self::Refused(..) | Self::Done(..) => NoteKind::Plain,
        }
    }

    /// Fixed words only (V6).
    pub fn subtitle(&self) -> Option<&'static str> {
        Some(match self {
            Self::Connecting(_) => "Reaching the Gateway",
            Self::Failed(_, r) => match r {
                Some(FailReason::AuthFailed) => "Sign-in refused",
                Some(FailReason::AuthNeeded) => "Sign-in timed out",
                Some(FailReason::EngineCrashed) => "VPN program stopped",
                Some(FailReason::UnsupportedInput) => "Unsupported sign-in",
                Some(FailReason::RouteOverlap | FailReason::RoutesOutsidePolicy) => {
                    "Routes refused"
                }
                Some(FailReason::ReconnectExhausted) => "Connection lost",
                None => return None,
            },
            _ => return None,
        })
    }

    /// The Profile the note is about, for its buttons.
    pub fn profile(&self) -> &str {
        match self {
            Self::Connecting(p)
            | Self::Up(p)
            | Self::Dropped(p)
            | Self::Reconnecting(p)
            | Self::Failed(p, _)
            | Self::Prompt(p, _)
            | Self::Refused(p, _)
            | Self::Done(p, _) => p,
        }
    }

    pub fn actions(&self) -> &'static [(NoteAction, &'static str)] {
        match self {
            Self::Connecting(_) | Self::Reconnecting(_) => &[(NoteAction::Show, "Show progress")],
            Self::Failed(..) => &[(NoteAction::Retry, "Try again"), (NoteAction::Show, "Show")],
            _ => &[],
        }
    }
}

struct Seen {
    profile: String,
    state: TunnelState,
    /// Last state other than `needs_input`, which hides what came before.
    base: TunnelState,
    /// `up`, `reauth` or `reconnecting` was seen.
    was_up: bool,
    /// This outage already raised a notification.
    told: bool,
}

/// What this GUI has seen of each Tunnel: turns state changes into
/// notifications, and tells a mid-life prompt from a first-connect one
/// (SPEC §C.gui T31; `requested_by` does not say).
#[derive(Default)]
pub struct Tracker {
    seen: BTreeMap<TunnelId, Seen>,
    /// Tunnels this GUI asked to disconnect.
    asked: BTreeSet<TunnelId>,
}

impl Tracker {
    /// First attach: learn the state, say nothing.
    pub fn attach(&mut self, m: &Mirror) {
        self.seen.clear();
        for t in m.tunnels() {
            self.tunnel(t);
        }
    }

    /// After a resync: notifications for whatever changed meanwhile.
    pub fn resync(&mut self, m: &Mirror) -> Vec<Note> {
        let gone: Vec<TunnelId> = self
            .seen
            .keys()
            .filter(|id| m.tunnel(id).is_none())
            .cloned()
            .collect();
        let mut notes: Vec<Note> = gone.iter().filter_map(|id| self.removed(id)).collect();
        notes.extend(m.tunnels().filter_map(|t| self.tunnel(t)));
        notes
    }

    pub fn tunnel(&mut self, t: &TunnelInfo) -> Option<Note> {
        use TunnelState as S;
        let lived = matches!(t.state, S::Up | S::Reauth | S::Reconnecting);
        let prev = self.seen.get(&t.id);
        let base = prev.map(|s| s.base);
        let told = prev.is_some_and(|s| s.told);
        let was_up = prev.is_some_and(|s| s.was_up) || lived;
        let p = || t.profile.clone();
        let note = match t.state {
            S::Up if !matches!(base, Some(S::Up | S::Reauth)) => Some(Note::Up(p())),
            S::Reconnecting if !told => Some(Note::Reconnecting(p())),
            S::Failed if base != Some(S::Failed) => Some(Note::Failed(p(), t.reason)),
            _ => None,
        };
        let told = match t.state {
            S::Reconnecting => true,
            S::Up => false,
            _ => told,
        };
        let base = match (t.state, base) {
            (S::NeedsInput, Some(b)) => b,
            (s, _) => s,
        };
        let seen = Seen {
            profile: p(),
            state: t.state,
            base,
            was_up,
            told,
        };
        self.seen.insert(t.id.clone(), seen);
        note
    }

    pub fn removed(&mut self, id: &TunnelId) -> Option<Note> {
        let asked = self.asked.remove(id);
        let s = self.seen.remove(id)?;
        (s.was_up && !asked && s.state != TunnelState::Failed).then_some(Note::Dropped(s.profile))
    }

    /// The user asked this GUI to disconnect it.
    pub fn asked(&mut self, id: &TunnelId) {
        self.asked.insert(id.clone());
    }

    /// Open the prompt window with focus? Otherwise badge + notification.
    pub fn takes_focus(&self, m: &Mirror, p: &PromptInfo) -> bool {
        m.is_own(p) || self.seen.get(&p.tunnel).is_some_and(|s| s.was_up)
    }
}

/// Gateway-chosen text, safe to show: no control or bidi-override characters, bounded.
pub fn clean(s: &str) -> String {
    s.chars()
        .filter(|c| !c.is_control() && !matches!(c, '\u{200e}' | '\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}'))
        .take(300)
        .collect()
}

#[cfg(test)]
pub mod fixture {
    use tunnelkeeper_api::wire::*;

    pub fn tunnel(n: u64, profile: &str, state: TunnelState) -> TunnelInfo {
        TunnelInfo {
            id: TunnelId::new(1, n),
            profile: profile.into(),
            state,
            engine: Engine::Openvpn2,
            gateway: None,
            prompt: None,
            reason: None,
            attempt: None,
            retry_in_s: None,
            profile_outdated: false,
            warnings: Vec::new(),
        }
    }

    pub fn profile(name: &str, valid: bool) -> ProfileMeta {
        ProfileMeta {
            name: name.into(),
            valid,
            protocol: None,
        }
    }

    pub fn field(name: &str, secret: bool, one_time: bool) -> PromptField {
        PromptField {
            name: name.into(),
            label: None,
            secret,
            one_time,
            blob: false,
        }
    }

    pub fn prompt(n: u64, tunnel: u64, by: Option<u64>, fields: Vec<PromptField>) -> PromptInfo {
        PromptInfo {
            id: PromptId::new(1, n),
            tunnel: TunnelId::new(1, tunnel),
            kind: PromptKind::Password,
            fields,
            login_url: None,
            saml_server: None,
            expires_in_s: 120,
            requested_by: by,
        }
    }

    /// Daemon snapshot for a Client whose connection id is 7.
    pub fn snapshot(
        tunnels: Vec<TunnelInfo>,
        prompts: Vec<PromptInfo>,
        profiles: Vec<ProfileMeta>,
    ) -> Snapshot {
        Snapshot {
            api: API_VERSION,
            epoch: 1,
            seq: 0,
            conn: 7,
            uid: 501,
            tunnels,
            prompts,
            profiles,
        }
    }
}

#[cfg(test)]
mod tests;
