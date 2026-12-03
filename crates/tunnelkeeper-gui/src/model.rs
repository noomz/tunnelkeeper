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
    Prompt(String),
    Forget(String),
    StartAtLogin,
    Quit,
}

impl Click {
    pub fn id(&self) -> String {
        match self {
            Self::Connect(p) => format!("connect:{p}"),
            Self::Disconnect(t) => format!("disconnect:{}", t.0),
            Self::Prompt(p) => format!("prompt:{p}"),
            Self::Forget(p) => format!("forget:{p}"),
            Self::StartAtLogin => "login".into(),
            Self::Quit => "quit".into(),
        }
    }

    pub fn parse(id: &str) -> Option<Self> {
        match id {
            "login" => return Some(Self::StartAtLogin),
            "quit" => return Some(Self::Quit),
            _ => {}
        }
        let (kind, arg) = id.split_once(':')?;
        Some(match kind {
            "connect" => Self::Connect(arg.into()),
            "disconnect" => Self::Disconnect(TunnelId(arg.into())),
            "prompt" => Self::Prompt(arg.into()),
            "forget" => Self::Forget(arg.into()),
            _ => return None,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Row {
    Text(String),
    Item(String, Click),
    Check(String, bool, Click),
    Sub(String, Vec<Row>),
    Separator,
}

/// `start_at_login`: None = the OS cannot say; the row is left out.
pub fn menu(link: &Link, m: Option<&Mirror>, start_at_login: Option<bool>) -> Vec<Row> {
    let mut rows = Vec::new();
    match (link, m) {
        (Link::Up, Some(m)) => rows.extend(live_rows(m)),
        (Link::Down(hint), _) => {
            rows.push(Row::Text("Daemon not reachable".into()));
            rows.extend(
                hint.iter()
                    .flat_map(|h| h.lines())
                    .map(|l| Row::Text(l.trim().into())),
            );
        }
        _ => rows.push(Row::Text("Connecting to the Daemon…".into())),
    }
    rows.push(Row::Separator);
    if let Some(on) = start_at_login {
        rows.push(Row::Check("Start at login".into(), on, Click::StartAtLogin));
    }
    rows.push(Row::Item("Quit Tunnelkeeper".into(), Click::Quit));
    rows
}

fn live_rows(m: &Mirror) -> Vec<Row> {
    let mut rows: Vec<Row> = m
        .prompts()
        .map(|p| {
            let profile = profile_of(m, &p.tunnel);
            Row::Item(
                format!("Answer: {profile} ({})…", prompt_name(p.kind)),
                Click::Prompt(p.id.0.clone()),
            )
        })
        .collect();
    if !rows.is_empty() {
        rows.push(Row::Separator);
    }
    let mut names: BTreeSet<&str> = m.profiles().iter().map(|p| p.name.as_str()).collect();
    // A live Tunnel outlives its deleted Profile.
    names.extend(m.tunnels().map(|t| t.profile.as_str()));
    if names.is_empty() {
        rows.push(Row::Text("No Profiles".into()));
    }
    for name in names {
        let meta = m.profiles().iter().find(|p| p.name == name);
        let tunnel = m.tunnels().find(|t| t.profile == name);
        rows.push(profile_row(name, meta, tunnel));
    }
    rows
}

fn profile_row(name: &str, meta: Option<&ProfileMeta>, t: Option<&TunnelInfo>) -> Row {
    let valid = meta.is_some_and(|p| p.valid);
    let state = match t {
        Some(t) => state_text(t),
        None if meta.is_some() && !valid => "invalid Profile".into(),
        None => "off".into(),
    };
    let mut sub = Vec::new();
    match t {
        Some(t) if t.state == TunnelState::Failed => {
            if valid {
                sub.push(Row::Item("Connect".into(), Click::Connect(name.into())));
            }
            sub.push(Row::Item("Dismiss".into(), Click::Disconnect(t.id.clone())));
        }
        Some(t) if t.state == TunnelState::Disconnecting => {}
        Some(t) => sub.push(Row::Item(
            "Disconnect".into(),
            Click::Disconnect(t.id.clone()),
        )),
        None if valid => sub.push(Row::Item("Connect".into(), Click::Connect(name.into()))),
        None => {}
    }
    if let Some(t) = t {
        if t.profile_outdated {
            sub.push(Row::Text("Profile changed since connect".into()));
        }
        if t.warnings.contains(&Warning::DnsUnused) {
            sub.push(Row::Text("Gateway DNS not used".into()));
        }
    }
    sub.push(Row::Item(
        "Forget saved credentials…".into(),
        Click::Forget(name.into()),
    ));
    Row::Sub(format!("{name}: {state}"), sub)
}

fn state_text(t: &TunnelInfo) -> String {
    match t.state {
        TunnelState::Connecting => "connecting".into(),
        TunnelState::NeedsInput => "needs input".into(),
        TunnelState::Configuring => "configuring".into(),
        TunnelState::Up => "up".into(),
        TunnelState::Reauth => "re-authenticating".into(),
        TunnelState::Reconnecting => match t.attempt {
            Some(n) => format!("reconnecting (attempt {n})"),
            None => "reconnecting".into(),
        },
        TunnelState::Disconnecting => "disconnecting".into(),
        TunnelState::Failed => format!("failed: {}", reason_text(t.reason)),
    }
}

fn reason_text(r: Option<FailReason>) -> &'static str {
    match r {
        Some(FailReason::AuthFailed) => "login refused",
        Some(FailReason::AuthNeeded) => "login not answered in time",
        Some(FailReason::EngineCrashed) => "Engine stopped",
        Some(FailReason::UnsupportedInput) => "the Gateway asked for something unsupported",
        Some(FailReason::RouteOverlap) => "routes overlap another Tunnel",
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
    Up(String),
    /// A Tunnel that was up is gone without this GUI asking for it.
    Dropped(String),
    Reconnecting(String),
    Failed(String, Option<FailReason>),
    Prompt(String, PromptKind),
    /// A command this user gave was refused.
    Refused(String, String),
}

impl Note {
    pub fn title(&self) -> String {
        match self {
            Self::Up(p) => format!("{p}: up"),
            Self::Dropped(p) => format!("{p}: dropped"),
            Self::Reconnecting(p) => format!("{p}: reconnecting"),
            Self::Failed(p, _) => format!("{p}: failed"),
            Self::Prompt(p, _) => format!("{p}: needs input"),
            Self::Refused(p, _) => format!("{p}: not done"),
        }
    }

    /// Fixed words only: never a value, and never text the Gateway chose.
    pub fn body(&self) -> String {
        match self {
            Self::Up(_) => "The Tunnel is up.".into(),
            Self::Dropped(_) => "The Tunnel is gone.".into(),
            Self::Reconnecting(_) => "The connection was lost; reconnecting.".into(),
            Self::Failed(_, r) => format!("Reason: {}.", reason_text(*r)),
            Self::Prompt(_, k) => {
                format!("Waiting for: {}. Answer it from the menu.", prompt_name(*k))
            }
            Self::Refused(_, why) => why.clone(),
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
mod tests {
    use super::fixture::*;
    use super::*;
    use TunnelState as S;

    fn mirror(t: Vec<TunnelInfo>, p: Vec<PromptInfo>) -> Mirror {
        Mirror::new(snapshot(
            t,
            p,
            vec![profile("corp", true), profile("bad", false)],
        ))
    }

    fn sub<'a>(rows: &'a [Row], start: &str) -> &'a [Row] {
        rows.iter()
            .find_map(|r| match r {
                Row::Sub(l, s) if l.starts_with(start) => Some(s.as_slice()),
                _ => None,
            })
            .unwrap_or_else(|| panic!("no {start} in {rows:?}"))
    }

    fn has(rows: &[Row], c: &Click) -> bool {
        rows.iter().any(|r| matches!(r, Row::Item(_, k) if k == c))
    }

    #[test]
    fn icon_precedence() {
        let i = |t, p| icon(&Link::Up, Some(&mirror(t, p)));
        let up = || tunnel(1, "corp", S::Up);
        assert_eq!(i(vec![], vec![]), Icon::Idle);
        assert_eq!(i(vec![tunnel(1, "corp", S::Failed)], vec![]), Icon::Idle);
        assert_eq!(i(vec![up()], vec![]), Icon::Up);
        for s in [S::Connecting, S::Configuring, S::Reauth, S::Reconnecting] {
            assert_eq!(i(vec![up(), tunnel(2, "b", s)], vec![]), Icon::Connecting);
        }
        let needs = vec![
            up(),
            tunnel(2, "b", S::NeedsInput),
            tunnel(3, "c", S::Connecting),
        ];
        assert_eq!(i(needs, vec![]), Icon::NeedsInput);
        // The prompt event comes before its Tunnel's needs_input.
        let p = prompt(1, 1, None, vec![field("password", true, false)]);
        assert_eq!(i(vec![up()], vec![p]), Icon::NeedsInput);
        let m = mirror(vec![up()], vec![]);
        assert_eq!(icon(&Link::Down(None), Some(&m)), Icon::Idle);
    }

    #[test]
    fn menu_rows_per_state() {
        let corp = |t: Option<TunnelInfo>| {
            let rows = menu(
                &Link::Up,
                Some(&mirror(t.into_iter().collect(), vec![])),
                Some(true),
            );
            sub(&rows, "corp: ").to_vec()
        };
        let connect = Click::Connect("corp".into());
        let disconnect = Click::Disconnect(TunnelId::new(1, 1));
        assert!(has(&corp(None), &connect));
        for s in [
            S::Connecting,
            S::NeedsInput,
            S::Configuring,
            S::Up,
            S::Reauth,
            S::Reconnecting,
        ] {
            let rows = corp(Some(tunnel(1, "corp", s)));
            assert!(has(&rows, &disconnect) && !has(&rows, &connect), "{s:?}");
        }
        let rows = corp(Some(tunnel(1, "corp", S::Failed)));
        assert!(has(&rows, &disconnect) && has(&rows, &connect));
        let rows = corp(Some(tunnel(1, "corp", S::Disconnecting)));
        assert!(!has(&rows, &disconnect) && !has(&rows, &connect));
        assert!(has(&rows, &Click::Forget("corp".into())));

        let rows = menu(&Link::Up, Some(&mirror(vec![], vec![])), None);
        assert!(!has(
            sub(&rows, "bad: invalid"),
            &Click::Connect("bad".into())
        ));
        // A Tunnel whose Profile was deleted can still be disconnected.
        let rows = menu(
            &Link::Up,
            Some(&mirror(vec![tunnel(1, "gone", S::Up)], vec![])),
            None,
        );
        assert!(has(sub(&rows, "gone: up"), &disconnect));
    }

    #[test]
    fn menu_shows_prompts_and_warnings() {
        let mut t = tunnel(1, "corp", S::NeedsInput);
        t.warnings.push(Warning::DnsUnused);
        t.profile_outdated = true;
        let p = prompt(4, 1, Some(99), vec![]);
        let rows = menu(&Link::Up, Some(&mirror(vec![t], vec![p])), None);
        assert!(has(&rows, &Click::Prompt("p1.4".into())));
        let texts = sub(&rows, "corp: needs input")
            .iter()
            .filter(|r| matches!(r, Row::Text(_)));
        assert_eq!(texts.count(), 2);
    }

    #[test]
    fn unreachable_daemon_menu() {
        let hint =
            Some("You are not in the group. Run:\n  sudo usermod -aG tunnelkeeper al".into());
        let rows = menu(&Link::Down(hint), Some(&mirror(vec![], vec![])), None);
        assert_eq!(rows[0], Row::Text("Daemon not reachable".into()));
        assert_eq!(
            rows[2],
            Row::Text("sudo usermod -aG tunnelkeeper al".into())
        );
        assert!(!rows.iter().any(|r| matches!(r, Row::Sub(..))));
        assert!(has(&rows, &Click::Quit));
    }

    #[test]
    fn click_ids_round_trip() {
        for c in [
            Click::Connect("a-b".into()),
            Click::Disconnect(TunnelId::new(3, 4)),
            Click::Prompt("p1.2".into()),
            Click::Forget("x".into()),
            Click::StartAtLogin,
            Click::Quit,
        ] {
            assert_eq!(Click::parse(&c.id()), Some(c));
        }
        assert_eq!(Click::parse("nope:x"), None);
    }

    #[test]
    fn notifications_on_transitions() {
        let mut tr = Tracker::default();
        let mut go = |s| tr.tunnel(&tunnel(1, "corp", s));
        assert_eq!(go(S::Connecting), None);
        assert_eq!(go(S::NeedsInput), None);
        assert_eq!(go(S::Configuring), None);
        assert_eq!(go(S::Up), Some(Note::Up("corp".into())));
        assert_eq!(go(S::Up), None);
        // A re-auth is not a new "up", with or without a prompt in between.
        assert_eq!(go(S::Reauth), None);
        assert_eq!(go(S::NeedsInput), None);
        assert_eq!(go(S::Up), None);
        // One notification per outage, then "up" again.
        assert_eq!(go(S::Reconnecting), Some(Note::Reconnecting("corp".into())));
        assert_eq!(go(S::NeedsInput), None);
        assert_eq!(go(S::Reconnecting), None);
        assert_eq!(go(S::Up), Some(Note::Up("corp".into())));
        assert_eq!(go(S::Failed), Some(Note::Failed("corp".into(), None)));
        assert_eq!(go(S::Failed), None);
        assert_eq!(tr.removed(&TunnelId::new(1, 1)), None);
    }

    #[test]
    fn dropped_only_when_not_asked() {
        let id = TunnelId::new(1, 1);
        let up = tunnel(1, "corp", S::Up);
        let mut tr = Tracker::default();
        tr.tunnel(&up);
        tr.tunnel(&tunnel(1, "corp", S::Disconnecting));
        assert_eq!(tr.removed(&id), Some(Note::Dropped("corp".into())));
        tr.tunnel(&up);
        tr.asked(&id);
        assert_eq!(tr.removed(&id), None);
        // Never up: cancelling a connect is not a drop.
        tr.tunnel(&tunnel(1, "corp", S::Connecting));
        assert_eq!(tr.removed(&id), None);
    }

    #[test]
    fn attach_is_silent_resync_is_not() {
        let mut tr = Tracker::default();
        tr.attach(&mirror(
            vec![tunnel(1, "corp", S::Up), tunnel(2, "b", S::Failed)],
            vec![],
        ));
        let same = mirror(
            vec![tunnel(1, "corp", S::Up), tunnel(2, "b", S::Failed)],
            vec![],
        );
        assert_eq!(tr.resync(&same), vec![]);
        // Daemon restarted: the Tunnel is gone.
        assert_eq!(
            tr.resync(&mirror(vec![], vec![])),
            vec![Note::Dropped("corp".into())]
        );
    }

    #[test]
    fn focus_for_own_and_midlife_prompts_only() {
        let own = prompt(1, 1, Some(7), vec![]);
        let cli = prompt(2, 2, Some(99), vec![]);
        let m = mirror(
            vec![
                tunnel(1, "corp", S::Connecting),
                tunnel(2, "b", S::Connecting),
            ],
            vec![own.clone(), cli.clone()],
        );
        let mut tr = Tracker::default();
        tr.attach(&m);
        assert!(tr.takes_focus(&m, &own));
        assert!(
            !tr.takes_focus(&m, &cli),
            "a CLI login is never interrupted"
        );
        tr.tunnel(&tunnel(2, "b", S::Up));
        tr.tunnel(&tunnel(2, "b", S::NeedsInput));
        assert!(tr.takes_focus(&m, &cli), "mid-life prompt");
        // No history after a GUI start.
        let mut fresh = Tracker::default();
        fresh.attach(&mirror(
            vec![tunnel(2, "b", S::NeedsInput)],
            vec![cli.clone()],
        ));
        assert!(!fresh.takes_focus(&m, &cli));
    }

    #[test]
    fn gateway_text_is_cleaned() {
        assert_eq!(clean("a\u{202e}b\n\u{1b}c"), "abc");
        assert_eq!(clean(&"x".repeat(999)).len(), 300);
    }
}
