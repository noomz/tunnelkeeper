//! The GUI's Client of the Daemon API (§C.gui, I.api): one task owns the socket, the prompts it
//! shows and the saved credentials. Menu clicks and windows reach it as [`Cmd`]s.
//!
//! Saved credentials (V33): one [`Vault`] per Tunnel on its own thread, because keychain calls
//! block and may show a system dialog; its jobs run in order. Saved values answer a prompt without
//! the user only when this GUI's own connect raised it; any other prompt waits for a submit.

use std::collections::{BTreeMap, BTreeSet};
use std::io::ErrorKind;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::mpsc as std_mpsc;
use std::time::Duration;

use tokio::sync::{mpsc, oneshot};
use tokio::time::Instant;
use tunnelkeeper_api::reach::{Os, hint, membership};
use tunnelkeeper_api::wire::{
    AnswerValues, Command, Event, FailReason, PromptId, PromptInfo, PromptOutcome, TunnelId,
    TunnelInfo, TunnelState,
};
use tunnelkeeper_api::{Client, ClientError, ErrorCode, Mirror, Update};
use tunnelkeeper_keychain::{Fill, Store, Vault};

use url::Url;
use zeroize::Zeroizing;

use crate::browser;
use crate::form::{self, Submitted, View};
use crate::model::{Link, Note, NoteAction, Tracker, clean, profile_of};
use crate::saml;
use crate::settings::{self, ListRow, Offers, Prefs};
use crate::status::{self, Action, Watch};

/// What the task shows. Calls must not block.
pub trait Ui: Send + 'static {
    /// `answered`: Tunnels with a prompt this GUI saw answered (menu reads "Signing in").
    fn render(&self, link: &Link, mirror: Option<&Mirror>, answered: &BTreeSet<TunnelId>);
    fn notify(&self, note: Note);
    /// Open (or raise) the window of a prompt, with focus.
    fn show_prompt(&self, id: &PromptId);
    /// Open (or raise) the built-in SAML window of a prompt (T32).
    fn show_saml(&self, id: &PromptId, title: &str, target: &saml::Target);
    /// Open (or raise) the browser sign-in window of a prompt (T46); it draws `Cmd::BrowserView`.
    fn show_browser(&self, id: &PromptId);
    /// Close only the browser sign-in window of a prompt (switch to the built-in window).
    fn close_browser(&self, id: &PromptId);
    /// The default browser; false = it could not start (the window then shows the URL).
    fn open_url(&self, url: &Url) -> bool;
    /// Starts a browser login's network part (`browser::Running::spawn`); its steps come back
    /// as `Cmd::Browser`.
    fn start_browser(&self, job: browser::Job) -> browser::Running;
    fn close_prompt(&self, id: &PromptId);
    /// Open (or raise) the status window of a Profile (T55).
    fn show_status(&self, profile: &str);
    fn close_status(&self, profile: &str);
}

/// What this Client can host (V27: grants nothing).
const CAPS: [&str; 1] = ["saml"];

pub type Stores = Arc<dyn Fn() -> Option<Box<dyn Store>> + Send + Sync>;

pub enum Cmd {
    Connect(String),
    Disconnect(TunnelId),
    DisconnectAll,
    OpenPrompt(PromptId),
    /// The menu row of a Profile with a Tunnel: its status window (T55).
    Status(String),
    /// None = nothing to show: the window closes.
    StatusView(String, oneshot::Sender<Option<status::View>>),
    StatusAction(String, Action),
    /// The user closed a status window.
    StatusClosed(String),
    /// A notification button.
    NoteAction(String, NoteAction),
    /// None = the prompt is closed.
    View(PromptId, oneshot::Sender<Option<View>>),
    /// Empty = sent; else what to tell the user.
    Submit(PromptId, Submitted, oneshot::Sender<Vec<String>>),
    Forget(String, oneshot::Sender<Result<usize, String>>),
    /// From a vault thread.
    Filled(PromptId, Fill, bool),
    Warning(String, String),
    /// From a SAML window: the answer it found. Empty reply = sent.
    SamlResult(PromptId, AnswerValues, oneshot::Sender<Vec<String>>),
    /// From a browser login task (T46).
    Browser(PromptId, browser::Step),
    /// A `globalprotectcallback:` URL payload the OS handed to this app (V46: bound or dropped).
    Callback(Zeroizing<String>),
    /// The browser sign-in window; None = nothing to show, it closes.
    BrowserView(PromptId, oneshot::Sender<Option<browser::View>>),
    BrowserAction(PromptId, browser::Action),
    /// The user closed a browser sign-in window.
    BrowserClosed(PromptId),
    /// Settings (T60): the General switches changed.
    Prefs(Prefs),
    /// The Profiles list; None = the Daemon is not reachable.
    Profiles(oneshot::Sender<Option<Vec<ListRow>>>),
    /// `profile_get`: (TOML, rev).
    ProfileGet(String, oneshot::Sender<Result<(String, String), String>>),
    /// Create-only `profile_put` (Import…).
    ProfilePut(String, String, oneshot::Sender<Result<(), String>>),
    /// `profile_delete` of the rev the user saw, then its saved credentials go too.
    ProfileDelete(String, String, oneshot::Sender<Result<(), String>>),
    /// Connect whose prompts the imported credentials answer; saved once up (V33, T27).
    ConnectWith(String, Offers),
    /// Disconnect the Profile's Tunnel.
    DisconnectProfile(String),
    /// Profiles whose Tunnel is live: the update warning and the reconnect record (T61).
    #[cfg_attr(not(target_os = "macos"), allow(dead_code))]
    LiveProfiles(oneshot::Sender<Vec<String>>),
    /// Live Tunnels with connected/connecting status for the update warning (T65).
    #[cfg_attr(not(target_os = "macos"), allow(dead_code))]
    LiveTunnels(oneshot::Sender<Vec<LiveTunnel>>),
    /// Connect these once the Daemon answers: the Profiles up before an update (T61).
    ReconnectAfter(Vec<String>),
    /// A notification from outside the task (Linux release notice, T61).
    #[cfg_attr(target_os = "macos", allow(dead_code))]
    Notify(Note),
}

/// Wait between attempts to reach the Daemon.
const RETRY: Duration = Duration::from_secs(2);
/// Another Client's prompt is announced only if still open after this long (B56): a Client that
/// answers from saved values (CLI `connect`) closes it in milliseconds.
#[cfg(not(test))]
const NOTE_GRACE: Duration = Duration::from_secs(3);
#[cfg(test)]
const NOTE_GRACE: Duration = Duration::from_millis(300);
const ATTACH_TIMEOUT: Duration = Duration::from_secs(5);

// ---- vault thread ----

enum Job {
    Fill(PromptInfo),
    AskAll(PromptInfo),
    Answered(Fill, AnswerValues),
    Save(bool),
    Up,
    Failed(Option<FailReason>),
    Forget(oneshot::Sender<Result<usize, String>>),
}

struct VaultThread(std_mpsc::Sender<Job>);

impl VaultThread {
    /// `offers`: imported credentials of this Profile (T60 Import…), saved once up.
    fn spawn(
        profile: String,
        stores: Stores,
        out: mpsc::UnboundedSender<Cmd>,
        offers: Offers,
    ) -> Self {
        let (tx, rx) = std_mpsc::channel();
        std::thread::spawn(move || {
            let mut vault = Vault::new(profile.clone(), stores());
            if !offers.is_empty() {
                vault.set_save(true);
            }
            for (field, value) in offers {
                vault.offer(&field, value);
            }
            while let Ok(job) = rx.recv() {
                match job {
                    Job::Fill(p) => {
                        let fill = vault.fill(&p);
                        let _ = out.send(Cmd::Filled(p.id, fill, vault.has_store()));
                    }
                    Job::AskAll(p) => {
                        let fill = vault.ask_all(&p);
                        let _ = out.send(Cmd::Filled(p.id, fill, vault.has_store()));
                    }
                    Job::Answered(fill, typed) => vault.answered(fill, &typed),
                    Job::Save(on) => vault.set_save(on),
                    Job::Up => {
                        vault.up();
                    }
                    Job::Failed(reason) => vault.failed(reason),
                    Job::Forget(reply) => {
                        vault.set_save(false);
                        let _ = reply.send(forget(&stores, &profile));
                    }
                }
                for w in vault.take_warnings() {
                    let _ = out.send(Cmd::Warning(profile.clone(), w));
                }
            }
        });
        Self(tx)
    }

    fn send(&self, job: Job) {
        // The thread ends only when this handle is dropped.
        let _ = self.0.send(job);
    }
}

fn forget(stores: &Stores, profile: &str) -> Result<usize, String> {
    match stores() {
        Some(s) => s.forget(profile).map_err(|e| e.to_string()),
        None => Err("saved credentials are switched off".into()),
    }
}

/// The Daemon is not reachable: what Settings says.
const DOWN: &str = "The Daemon is not reachable.";

/// Plain words for a Profile store reply (§C.profile).
fn profile_error(e: &ClientError) -> String {
    match e {
        ClientError::Api(a) => match a.code {
            ErrorCode::ProfileBusy => "It is in use. Disconnect it first.".into(),
            ErrorCode::ProfileConflict => {
                "It changed since this window showed it, or one with this name exists.".into()
            }
            ErrorCode::NoSuchProfile => "There is no such Profile any more.".into(),
            ErrorCode::ProfileInvalid if !a.errors.is_empty() => invalid(a),
            _ => clean(&e.to_string()),
        },
        ClientError::Disconnected | ClientError::Connect(_) => DOWN.into(),
        e => clean(&e.to_string()),
    }
}

/// Plain words for a refused `connect` (V45): wire codes never reach the user.
fn connect_refusal(e: &ClientError) -> String {
    match e {
        ClientError::Api(a) => match a.code {
            ErrorCode::ProfileBusy => "It is already connected.".into(),
            ErrorCode::FullTunnelActive => {
                "Another Tunnel already carries all traffic. Disconnect it first.".into()
            }
            ErrorCode::RouteOverlap => {
                status::failure_text(Some(tunnelkeeper_api::wire::FailReason::RouteOverlap)).into()
            }
            ErrorCode::EngineBusy => "Another IPsec Tunnel is up, and the two do not have \
                 separate Gateway identities. Disconnect it first."
                .into(),
            ErrorCode::NoSuchProfile => "There is no such Profile any more.".into(),
            ErrorCode::ProfileInvalid if !a.errors.is_empty() => invalid(a),
            ErrorCode::ProfileInvalid => "The Profile is not valid.".into(),
            ErrorCode::DaemonStopping => "The Daemon is stopping.".into(),
            _ => clean(&e.to_string()),
        },
        ClientError::Disconnected | ClientError::Connect(_) => DOWN.into(),
        e => clean(&e.to_string()),
    }
}

/// The Daemon's reasons a Profile is not valid, joined.
fn invalid(a: &tunnelkeeper_api::error::ApiError) -> String {
    a.errors
        .iter()
        .map(|s| clean(s))
        .collect::<Vec<_>>()
        .join("; ")
}

/// The Profile's Tunnel that holds it (not failed, not on its way out), as the Daemon counts it.
fn live_tunnel(m: &Mirror, profile: &str) -> Option<TunnelId> {
    m.tunnels()
        .find(|t| {
            t.profile == profile
                && !matches!(t.state, TunnelState::Failed | TunnelState::Disconnecting)
        })
        .map(|t| t.id.clone())
}

/// Live Tunnel summary for the macOS update warning (T65).
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LiveTunnel {
    pub profile: String,
    pub connected: bool,
}

/// Profiles whose Tunnel is live, once each, sorted (T61).
fn live_profiles(m: &Mirror) -> Vec<String> {
    let mut v: Vec<String> = m
        .tunnels()
        .filter(|t| !matches!(t.state, TunnelState::Failed | TunnelState::Disconnecting))
        .map(|t| t.profile.clone())
        .collect();
    v.sort();
    v.dedup();
    v
}

/// Live Tunnels, once per Profile, sorted, with whether each is connected (T65).
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
fn live_tunnels(m: &Mirror) -> Vec<LiveTunnel> {
    let mut by_profile: BTreeMap<String, bool> = BTreeMap::new();
    for t in m
        .tunnels()
        .filter(|t| !matches!(t.state, TunnelState::Failed | TunnelState::Disconnecting))
    {
        let connected = matches!(t.state, TunnelState::Up | TunnelState::Reauth);
        by_profile
            .entry(t.profile.clone())
            .and_modify(|c| *c |= connected)
            .or_insert(connected);
    }
    by_profile
        .into_iter()
        .map(|(profile, connected)| LiveTunnel { profile, connected })
        .collect()
}

// ---- the task ----

struct Open {
    info: PromptInfo,
    profile: String,
    deadline: Instant,
    fill: Option<Fill>,
    has_store: bool,
    /// Answer without the user if every field is saved.
    auto: bool,
    /// Show the window once filled.
    show: bool,
    /// When to post its "needs input" notification, if still open (B56).
    note_at: Option<Instant>,
    filling: bool,
    errors: Vec<String>,
    waiting: Vec<oneshot::Sender<Option<View>>>,
}

impl Open {
    fn view(&self) -> Option<View> {
        let left = self
            .deadline
            .saturating_duration_since(Instant::now())
            .as_secs();
        self.fill.as_ref().map(|f| {
            form::view(
                &self.info,
                &self.profile,
                f,
                self.has_store,
                left,
                self.errors.clone(),
            )
        })
    }
}

pub struct Agent<U: Ui> {
    socket: PathBuf,
    ui: U,
    stores: Stores,
    tx: mpsc::UnboundedSender<Cmd>,
    link: Link,
    tracker: Tracker,
    open: BTreeMap<PromptId, Open>,
    vaults: BTreeMap<TunnelId, VaultThread>,
    /// Tunnels with a prompt this GUI saw answered (T55: "Signing in").
    answered: BTreeSet<TunnelId>,
    /// When this GUI first saw each Tunnel, and saw it up.
    seen_at: BTreeMap<TunnelId, (Instant, Option<Instant>)>,
    /// Open status windows, per Profile.
    status: BTreeMap<String, StatusWin>,
    /// Settings (T60).
    prefs: Prefs,
    /// Profiles of this GUI's Connect clicks with no outcome yet (V44).
    own: BTreeSet<String>,
    /// Imported credentials waiting for their Tunnel's first prompt.
    offers: BTreeMap<String, Offers>,
    /// Profiles to connect at the next attach: up before an update (T61).
    after_update: Vec<String>,
    /// The one browser login of this GUI (V46); others get the built-in window.
    browser: Option<BrowserLogin>,
}

/// A SAML prompt signing in in the default browser (T46).
struct BrowserLogin {
    prompt: PromptId,
    gp: bool,
    state: browser::State,
    /// The address the browser was sent to (shown when no browser opened).
    url: Option<Url>,
    /// The network task; dropped = stopped.
    _run: browser::Running,
}

/// One status window: what it watches, and since when.
struct StatusWin {
    watch: Watch,
    /// None = the `connect` reply is on its way.
    tunnel: Option<TunnelId>,
    /// This GUI's Connect click; None for a window opened from the menu.
    clicked: Option<Instant>,
    /// The page has drawn the refusal; else closing the window sends it as a notification.
    refusal_seen: bool,
}

impl<U: Ui> Agent<U> {
    pub fn new(socket: PathBuf, ui: U, stores: Stores, tx: mpsc::UnboundedSender<Cmd>) -> Self {
        Self {
            socket,
            ui,
            stores,
            tx,
            link: Link::Connecting,
            tracker: Tracker::default(),
            open: BTreeMap::new(),
            vaults: BTreeMap::new(),
            answered: BTreeSet::new(),
            seen_at: BTreeMap::new(),
            status: BTreeMap::new(),
            prefs: Prefs::default(),
            own: BTreeSet::new(),
            offers: BTreeMap::new(),
            after_update: Vec::new(),
            browser: None,
        }
    }

    /// The Settings switches at start, before any event is read (T60).
    pub fn with_prefs(mut self, prefs: Prefs) -> Self {
        self.prefs = prefs;
        self
    }

    /// Posts a notification unless a Settings switch hides it (V44: never a prompt, a refusal,
    /// or a failure of this GUI's own Connect that no open window shows).
    fn note(&mut self, n: Note) {
        let own_failure = match &n {
            Note::Up(p) => {
                self.own.remove(p);
                self.offers.remove(p);
                false
            }
            Note::Failed(p, _) => {
                self.offers.remove(p);
                self.own.remove(p) && !self.status.contains_key(p)
            }
            _ => false,
        };
        if self.prefs.shows(&n, own_failure) {
            self.ui.notify(n);
        }
    }

    /// Runs until every command sender is gone.
    pub async fn run(mut self, mut rx: mpsc::UnboundedReceiver<Cmd>) {
        let mut client: Option<Client> = None;
        self.ui.render(&self.link, None, &self.answered);
        loop {
            let Some(c) = client.as_mut() else {
                let connect = Client::connect(self.socket.clone(), CAPS.map(String::from).to_vec());
                match tokio::time::timeout(ATTACH_TIMEOUT, connect).await {
                    Ok(Ok(c)) => {
                        self.link = Link::Up;
                        self.tracker.attach(c.mirror());
                        let c = client.insert(c);
                        self.prompts(c.mirror());
                        self.ui.render(&self.link, Some(c.mirror()), &self.answered);
                        for p in std::mem::take(&mut self.after_update) {
                            self.connect(p, c).await;
                        }
                    }
                    Ok(Err(e)) => {
                        self.down(&e, None);
                        if !self.wait(&mut rx).await {
                            return;
                        }
                    }
                    Err(_) => {
                        self.down(&ClientError::Disconnected, None);
                        if !self.wait(&mut rx).await {
                            return;
                        }
                    }
                }
                continue;
            };
            let note_at = self.next_note();
            tokio::select! {
                cmd = rx.recv() => {
                    let Some(cmd) = cmd else { return };
                    self.command(cmd, c).await;
                }
                () = async {
                    match note_at {
                        Some(t) => tokio::time::sleep_until(t).await,
                        None => std::future::pending().await,
                    }
                } => self.due_notes(c.mirror()),
                u = c.next_update() => match u {
                    Ok(Update::Event(e)) => self.event(e, c).await,
                    Ok(Update::Resynced) => self.resynced(c.mirror()),
                    Err(e) => {
                        self.down(&e, Some(c.mirror()));
                        // Commands get their "Daemon down" answers during the pause, not after it.
                        if !self.wait(&mut rx).await {
                            return;
                        }
                        continue;
                    }
                },
            }
            self.ui.render(&self.link, Some(c.mirror()), &self.answered);
        }
    }

    fn down(&mut self, e: &ClientError, m: Option<&Mirror>) {
        let kind = match e {
            ClientError::Connect(io) => Some(io.kind()),
            _ => None,
        };
        // macOS: no Daemon behind the path → the GUI's own setup guide, not the CLI's "open the app".
        let missing = matches!(
            kind,
            Some(ErrorKind::NotFound | ErrorKind::ConnectionRefused)
        );
        self.link = if Os::current() == Os::MacOs && missing {
            Link::NoDaemon
        } else {
            Link::Down(hint(Os::current(), kind, membership))
        };
        self.ui.render(&self.link, m, &self.answered);
    }

    /// Not attached yet: answer commands while waiting. False = shut down.
    async fn wait(&mut self, rx: &mut mpsc::UnboundedReceiver<Cmd>) -> bool {
        let until = Instant::now() + RETRY;
        loop {
            tokio::select! {
                () = tokio::time::sleep_until(until) => return true,
                cmd = rx.recv() => match cmd {
                    None => return false,
                    Some(Cmd::Connect(p)) => {
                        self.ui.notify(Note::Refused(p, "The Daemon is not reachable.".into()));
                    }
                    Some(Cmd::Forget(p, reply)) => self.forget(p, None, reply),
                    Some(Cmd::View(_, reply)) => { let _ = reply.send(None); }
                    Some(Cmd::BrowserView(_, reply)) => { let _ = reply.send(None); }
                    Some(Cmd::Callback(p)) => {
                        eprintln!("browser: callback dropped, Daemon not reachable (len={})", p.len());
                    }
                    Some(Cmd::StatusView(_, reply)) => { let _ = reply.send(None); }
                    Some(Cmd::Prefs(p)) => self.prefs = p,
                    Some(Cmd::Profiles(reply)) => { let _ = reply.send(None); }
                    Some(
                        Cmd::ProfileGet(_, reply),
                    ) => { let _ = reply.send(Err(DOWN.into())); }
                    Some(
                        Cmd::ProfilePut(_, _, reply) | Cmd::ProfileDelete(_, _, reply),
                    ) => { let _ = reply.send(Err(DOWN.into())); }
                    Some(Cmd::ConnectWith(p, _)) => {
                        self.ui.notify(Note::Refused(p, DOWN.into()));
                    }
                    Some(Cmd::Submit(_, _, reply) | Cmd::SamlResult(_, _, reply)) => {
                        let _ = reply.send(vec!["The Daemon is not reachable.".into()]);
                    }
                    Some(Cmd::LiveProfiles(reply)) => { let _ = reply.send(Vec::new()); }
                    Some(Cmd::LiveTunnels(reply)) => { let _ = reply.send(Vec::new()); }
                    Some(Cmd::ReconnectAfter(v)) => self.after_update = v,
                    Some(Cmd::Notify(n)) => self.ui.notify(n),
                    Some(_) => {}
                }
            }
        }
    }

    async fn command(&mut self, cmd: Cmd, c: &mut Client) {
        match cmd {
            Cmd::Connect(profile) => self.connect(profile, c).await,
            Cmd::Disconnect(id) => self.disconnect(id, c).await,
            Cmd::DisconnectAll => {
                let up: Vec<TunnelId> = c
                    .mirror()
                    .tunnels()
                    .filter(|t| matches!(t.state, TunnelState::Up | TunnelState::Reauth))
                    .map(|t| t.id.clone())
                    .collect();
                for id in up {
                    self.disconnect(id, c).await;
                }
            }
            Cmd::Status(profile) => self.open_status(&profile, c.mirror()),
            Cmd::StatusView(profile, reply) => {
                let v = self.status_view(&profile, c.mirror());
                if v.is_some()
                    && let Some(w) = self.status.get_mut(&profile)
                {
                    w.refusal_seen |= w.watch.refused.is_some();
                }
                let _ = reply.send(v);
            }
            Cmd::StatusAction(profile, action) => self.status_action(profile, action, c).await,
            Cmd::StatusClosed(profile) => self.status_closed(&profile),
            Cmd::NoteAction(profile, NoteAction::Show) => self.open_status(&profile, c.mirror()),
            Cmd::NoteAction(profile, NoteAction::Retry) => self.connect(profile, c).await,
            Cmd::OpenPrompt(id) => self.open_prompt(&id, c.mirror()),
            Cmd::View(id, reply) => match self.open.get_mut(&id) {
                Some(o) if o.fill.is_some() => {
                    let _ = reply.send(o.view());
                }
                Some(o) => o.waiting.push(reply),
                None => {
                    let _ = reply.send(None);
                }
            },
            Cmd::Submit(id, s, reply) => {
                let errors = self.submit(&id, &s, c).await;
                let _ = reply.send(errors);
            }
            Cmd::Forget(profile, reply) => self.forget(profile, Some(c.mirror()), reply),
            Cmd::Filled(id, fill, has_store) => self.filled(&id, fill, has_store, c).await,
            Cmd::Warning(profile, w) => self.ui.notify(Note::Refused(profile, clean(&w))),
            Cmd::SamlResult(id, values, reply) => {
                let errors = self.answer(&id, values, c).await;
                let _ = reply.send(errors);
            }
            Cmd::Browser(id, step) => self.browser_step(&id, step, c).await,
            Cmd::Callback(payload) => self.callback(&payload, c).await,
            Cmd::BrowserView(id, reply) => {
                let _ = reply.send(self.browser_view(&id));
            }
            Cmd::BrowserAction(id, action) => self.browser_action(&id, action),
            Cmd::BrowserClosed(id) => {
                if self.browser.as_ref().is_some_and(|b| b.prompt == id) {
                    self.browser = None;
                }
            }
            Cmd::Prefs(p) => self.prefs = p,
            Cmd::LiveProfiles(reply) => {
                let _ = reply.send(live_profiles(c.mirror()));
            }
            Cmd::LiveTunnels(reply) => {
                let _ = reply.send(live_tunnels(c.mirror()));
            }
            Cmd::ReconnectAfter(v) => {
                for p in v {
                    self.connect(p, c).await;
                }
            }
            Cmd::Notify(n) => self.ui.notify(n),
            Cmd::Profiles(reply) => {
                // The client reconnects on its own; its mirror is stale until then.
                let rows =
                    (self.link == Link::Up).then(|| settings::profiles(c.mirror(), &self.answered));
                let _ = reply.send(rows);
            }
            Cmd::ProfileGet(name, reply) => {
                let r = match c.request(Command::ProfileGet { name }).await {
                    Ok(r) => Ok((r.toml.unwrap_or_default(), r.rev.unwrap_or_default())),
                    Err(e) => Err(profile_error(&e)),
                };
                let _ = reply.send(r);
            }
            Cmd::ProfilePut(name, toml, reply) => {
                let r = c
                    .request(Command::ProfilePut {
                        name,
                        toml,
                        base_rev: None,
                    })
                    .await;
                let _ = reply.send(r.map(drop).map_err(|e| profile_error(&e)));
            }
            Cmd::ProfileDelete(name, rev, reply) => {
                let r = c
                    .request(Command::ProfileDelete {
                        name: name.clone(),
                        base_rev: Some(rev),
                    })
                    .await;
                match r {
                    Ok(_) => {
                        // Settings › Delete also forgets (user 2026-12-11); the Profile is gone
                        // either way, so a keychain failure only warns.
                        let (tx, rx) = oneshot::channel();
                        self.forget(name.clone(), None, tx);
                        let out = self.tx.clone();
                        tokio::spawn(async move {
                            if let Ok(Err(e)) = rx.await {
                                let _ = out.send(Cmd::Warning(
                                    name,
                                    format!("Saved credentials not removed: {e}"),
                                ));
                            }
                        });
                        let _ = reply.send(Ok(()));
                    }
                    Err(e) => {
                        let _ = reply.send(Err(profile_error(&e)));
                    }
                }
            }
            Cmd::ConnectWith(profile, offers) => {
                if let Some(id) = live_tunnel(c.mirror(), &profile) {
                    self.follow(&profile, id, c.mirror());
                } else {
                    if !offers.is_empty() {
                        self.offers.insert(profile.clone(), offers);
                    }
                    self.connect(profile, c).await;
                }
            }
            Cmd::DisconnectProfile(profile) => {
                let id = c
                    .mirror()
                    .tunnels()
                    .find(|t| t.profile == profile)
                    .map(|t| t.id.clone());
                if let Some(id) = id {
                    self.disconnect(id, c).await;
                }
            }
        }
    }

    /// This GUI's Connect (T55): "Connecting" note and the status window at once, then the request.
    /// A Profile already live: its window, nothing sent (V45).
    async fn connect(&mut self, profile: String, c: &mut Client) {
        if let Some(id) = live_tunnel(c.mirror(), &profile) {
            self.follow(&profile, id, c.mirror());
            return;
        }
        self.note(Note::Connecting(profile.clone()));
        self.own.insert(profile.clone());
        if self.prefs.progress_window {
            self.status.insert(
                profile.clone(),
                StatusWin {
                    watch: Watch::new(&profile, true),
                    tunnel: None,
                    clicked: Some(Instant::now()),
                    refusal_seen: false,
                },
            );
            self.ui.show_status(&profile);
        }
        let r = c
            .request(Command::Connect {
                profile: profile.clone(),
            })
            .await;
        match r {
            Ok(reply) => {
                if let Some(w) = self.status.get_mut(&profile) {
                    w.tunnel = reply.tunnel;
                }
            }
            Err(e) => {
                self.own.remove(&profile);
                self.offers.remove(&profile);
                // Another Client's Tunnel came up while this click was on its way.
                if let ClientError::Api(a) = &e
                    && a.code == ErrorCode::ProfileBusy
                    && let Some(id) = live_tunnel(c.mirror(), &profile)
                {
                    self.follow(&profile, id, c.mirror());
                    return;
                }
                let why = connect_refusal(&e);
                match self.status.get_mut(&profile) {
                    Some(w) => w.watch.refused = Some(why),
                    None => self.ui.notify(Note::Refused(profile, why)),
                }
            }
        }
    }

    async fn disconnect(&mut self, id: TunnelId, c: &mut Client) {
        let profile = profile_of(c.mirror(), &id);
        self.own.remove(&profile);
        self.tracker.asked(&id);
        if let Err(e) = c.request(Command::Disconnect { tunnel: id }).await {
            self.ui
                .notify(Note::Refused(profile, clean(&e.to_string())));
        }
    }

    /// From the menu or a notification: the window of the Profile's current Tunnel.
    fn open_status(&mut self, profile: &str, m: &Mirror) {
        if !self.status.contains_key(profile) {
            let tunnel = m
                .tunnels()
                .find(|t| t.profile == profile)
                .map(|t| t.id.clone());
            let Some(id) = tunnel else {
                return;
            };
            self.watch(profile, id, m);
        }
        self.ui.show_status(profile);
    }

    /// The window of the Profile's live Tunnel `id`: kept when it already watches it (V45).
    fn follow(&mut self, profile: &str, id: TunnelId, m: &Mirror) {
        if self
            .status
            .get(profile)
            .is_none_or(|w| w.tunnel.as_ref() != Some(&id))
        {
            self.watch(profile, id, m);
        }
        self.ui.show_status(profile);
    }

    /// A window that watches Tunnel `id` as the menu opens it.
    fn watch(&mut self, profile: &str, id: TunnelId, m: &Mirror) {
        {
            let mut watch = Watch::new(profile, false);
            watch.answered = self.answered.contains(&id);
            if let Some(t) = m.tunnel(&id) {
                watch.saw(t);
            }
            self.status.insert(
                profile.to_owned(),
                StatusWin {
                    watch,
                    tunnel: Some(id),
                    clicked: None,
                    refusal_seen: false,
                },
            );
        }
    }

    fn status_view(&self, profile: &str, m: &Mirror) -> Option<status::View> {
        let w = self.status.get(profile)?;
        let t = match &w.tunnel {
            // Gone (cancelled, dismissed): nothing left to show.
            Some(id) => Some(m.tunnel(id)?),
            None => None,
        };
        let kind = t.and_then(|t| m.prompts().find(|p| p.tunnel == t.id).map(|p| p.kind));
        let now = Instant::now();
        let seen = t.and_then(|t| self.seen_at.get(&t.id));
        let since = match t.map(|t| t.state) {
            Some(TunnelState::Up | TunnelState::Reauth) => seen.and_then(|s| s.1),
            _ => w.clicked.or_else(|| seen.map(|s| s.0)),
        };
        let elapsed = since.map(|s| now.saturating_duration_since(s).as_secs());
        let mut v = status::view(&w.watch, t, kind, elapsed)?;
        // T46: the sign-in happens in the browser, not in a window of ours.
        let in_browser = self.browser.as_ref().is_some_and(|b| {
            matches!(b.state, browser::State::Waiting | browser::State::NoOpener)
                && t.is_some_and(|t| m.prompt(&b.prompt).is_some_and(|p| p.tunnel == t.id))
        });
        if in_browser && let Some(s) = v.steps.get_mut(1).filter(|s| s.sub.is_some()) {
            s.sub = Some("Continue in your browser".into());
        }
        Some(v)
    }

    async fn status_action(&mut self, profile: String, action: Action, c: &mut Client) {
        let tunnel = self.status.get(&profile).and_then(|w| w.tunnel.clone());
        match action {
            Action::Cancel | Action::Disconnect => {
                self.status.remove(&profile);
                self.ui.close_status(&profile);
                if let Some(id) = tunnel {
                    self.disconnect(id, c).await;
                }
            }
            // V3: a new attempt only on this click.
            Action::Retry => self.connect(profile, c).await,
            Action::Hide | Action::Close => {
                self.status_closed(&profile);
                self.ui.close_status(&profile);
            }
        }
    }

    /// A refusal the page never drew still reaches the user.
    fn status_closed(&mut self, profile: &str) {
        if let Some(w) = self.status.remove(profile)
            && let (Some(why), false) = (w.watch.refused, w.refusal_seen)
        {
            self.ui.notify(Note::Refused(profile.to_owned(), why));
        }
    }

    fn forget(
        &self,
        profile: String,
        m: Option<&Mirror>,
        reply: oneshot::Sender<Result<usize, String>>,
    ) {
        let live = m
            .and_then(|m| m.tunnels().find(|t| t.profile == profile))
            .and_then(|t| self.vaults.get(&t.id));
        match live {
            Some(v) => v.send(Job::Forget(reply)),
            None => {
                let stores = self.stores.clone();
                std::thread::spawn(move || {
                    let _ = reply.send(forget(&stores, &profile));
                });
            }
        }
    }

    async fn event(&mut self, e: Event, c: &mut Client) {
        match e {
            Event::Tunnel(t) => self.tunnel(&t),
            Event::TunnelRemoved { id, .. } => {
                self.removed(&id);
            }
            Event::Prompt(p) => self.prompt(p, c.mirror()),
            Event::PromptClosed { id, outcome, .. } => {
                // Answered by any Client (the CLI too): the Tunnel is "signing in" now.
                if outcome == PromptOutcome::Answered
                    && let Some(o) = self.open.get(&id)
                {
                    let (tunnel, profile) = (o.info.tunnel.clone(), o.profile.clone());
                    self.mark_answered(tunnel, &profile);
                }
                self.closed(&id);
            }
            Event::ProfilesChanged { .. } => {
                if let Ok(r) = c.request(Command::ProfileList).await
                    && let Some(list) = r.profiles
                {
                    c.mirror_mut().set_profiles(list);
                }
            }
            Event::Engine { .. } => {}
        }
    }

    fn tunnel(&mut self, t: &TunnelInfo) {
        if let Some(n) = self.tracker.tunnel(t) {
            self.note(n);
        }
        self.saw(t);
        self.settle(t);
    }

    /// Times and stages the status windows draw from.
    fn saw(&mut self, t: &TunnelInfo) {
        let now = Instant::now();
        let at = self.seen_at.entry(t.id.clone()).or_insert((now, None));
        match t.state {
            TunnelState::Up | TunnelState::Reauth => {
                at.1.get_or_insert(now);
            }
            _ => at.1 = None,
        }
        if let Some(w) = self.status.get_mut(&t.profile) {
            // The reply may come after the first event of its Tunnel (§C.api).
            if w.tunnel.is_none() && w.clicked.is_some() && t.state != TunnelState::Failed {
                w.tunnel = Some(t.id.clone());
            }
            if w.tunnel.as_ref() == Some(&t.id) {
                w.watch.saw(t);
            }
        }
    }

    /// Tells the vault how the Tunnel's attempt ended, if it did.
    fn settle(&mut self, t: &TunnelInfo) {
        match t.state {
            TunnelState::Up => {
                if let Some(v) = self.vaults.get(&t.id) {
                    v.send(Job::Up);
                }
            }
            TunnelState::Failed => {
                if let Some(v) = self.vaults.remove(&t.id) {
                    v.send(Job::Failed(t.reason));
                }
            }
            _ => {}
        }
    }

    fn removed(&mut self, id: &TunnelId) {
        if let Some(n) = self.tracker.removed(id) {
            self.note(n);
        }
        self.answered.remove(id);
        self.seen_at.remove(id);
        if let Some(v) = self.vaults.remove(id) {
            v.send(Job::Failed(None));
        }
    }

    fn resynced(&mut self, m: &Mirror) {
        self.link = Link::Up;
        for n in self.tracker.resync(m) {
            self.note(n);
        }
        let gone: Vec<TunnelId> = self
            .vaults
            .keys()
            .filter(|id| m.tunnel(id).is_none())
            .cloned()
            .collect();
        for id in gone {
            if let Some(v) = self.vaults.remove(&id) {
                v.send(Job::Failed(None));
            }
        }
        for t in m.tunnels() {
            self.saw(t);
            self.settle(t);
        }
        self.answered.retain(|id| m.tunnel(id).is_some());
        self.seen_at.retain(|id, _| m.tunnel(id).is_some());
        let closed: Vec<PromptId> = self
            .open
            .keys()
            .filter(|id| m.prompt(id).is_none())
            .cloned()
            .collect();
        for id in closed {
            self.closed(&id);
        }
        self.prompts(m);
    }

    fn prompts(&mut self, m: &Mirror) {
        let new: Vec<PromptInfo> = m
            .prompts()
            .filter(|p| !self.open.contains_key(&p.id))
            .cloned()
            .collect();
        for p in new {
            self.prompt(p, m);
        }
    }

    fn prompt(&mut self, p: PromptInfo, m: &Mirror) {
        if self.open.contains_key(&p.id) {
            return;
        }
        let focus = self.tracker.takes_focus(m, &p);
        let profile = profile_of(m, &p.tunnel);
        let id = p.id.clone();
        let open = Open {
            profile,
            deadline: Instant::now() + Duration::from_secs(p.expires_in_s.into()),
            auto: m.is_own(&p),
            info: p,
            fill: None,
            has_store: false,
            show: focus,
            note_at: (!focus).then(|| Instant::now() + NOTE_GRACE),
            filling: false,
            errors: Vec::new(),
            waiting: Vec::new(),
        };
        self.open.insert(id.clone(), open);
        if focus {
            self.fill(&id);
        }
    }

    fn next_note(&self) -> Option<Instant> {
        self.open.values().filter_map(|o| o.note_at).min()
    }

    /// Posts the "needs input" notifications whose grace ran out on a prompt still open.
    fn due_notes(&mut self, m: &Mirror) {
        let now = Instant::now();
        let mut due = Vec::new();
        for (id, o) in &mut self.open {
            if o.note_at.is_some_and(|t| t <= now) {
                o.note_at = None;
                if m.prompt(id).is_some() {
                    due.push(Note::Prompt(o.profile.clone(), o.info.kind));
                }
            }
        }
        for n in due {
            self.ui.notify(n);
        }
    }

    /// The menu item: any prompt may be answered here.
    fn open_prompt(&mut self, id: &PromptId, m: &Mirror) {
        if m.prompt(id).is_none() {
            return;
        }
        let Some(o) = self.open.get_mut(id) else {
            return;
        };
        o.show = true;
        o.note_at = None;
        if o.fill.is_some() {
            self.show(id);
        } else {
            self.fill(id);
        }
    }

    /// SAML prompts with a usable `saml_server` try the default browser first (T46), else get the
    /// built-in window; others the form. One browser login at a time (V46).
    fn show(&mut self, id: &PromptId) {
        let Some(o) = self.open.get(id) else {
            return;
        };
        let Some(t) = saml::target(&o.info) else {
            self.ui.show_prompt(id);
            return;
        };
        match &self.browser {
            Some(b) if b.prompt == *id => self.ui.show_browser(id),
            // GP needs the stage for its own prelogin; Forti decides by the Profile flag.
            None if !t.gp || t.stage.is_some() => {
                let job = browser::Job {
                    prompt: id.clone(),
                    profile: o.profile.clone(),
                    target: t.clone(),
                    tx: self.tx.clone(),
                };
                self.browser = Some(BrowserLogin {
                    prompt: id.clone(),
                    gp: t.gp,
                    state: browser::State::Starting,
                    url: None,
                    _run: self.ui.start_browser(job),
                });
            }
            _ => self.show_window(id),
        }
    }

    /// The built-in SAML window (T32).
    fn show_window(&self, id: &PromptId) {
        let Some(o) = self.open.get(id) else {
            return;
        };
        if let Some(t) = saml::target(&o.info) {
            let title = format!("Sign in — {}", o.profile);
            self.ui.show_saml(id, &title, &t);
        }
    }

    // ---- browser-first SAML (T46, V46) ----

    async fn browser_step(&mut self, id: &PromptId, step: browser::Step, c: &mut Client) {
        // A step of a login that was stopped or replaced: not ours any more.
        let Some(b) = self.browser.as_mut().filter(|b| b.prompt == *id) else {
            return;
        };
        match step {
            browser::Step::Open(url) => {
                b.state = if self.ui.open_url(&url) {
                    browser::State::Waiting
                } else {
                    browser::State::NoOpener
                };
                b.url = Some(url);
                self.ui.show_browser(id);
            }
            browser::Step::Window => {
                self.browser = None;
                self.ui.close_browser(id);
                self.show_window(id);
            }
            browser::Step::KeyMismatch => {
                b.state = browser::State::KeyMismatch;
                self.ui.show_browser(id);
            }
            browser::Step::Failed => {
                b.state = browser::State::Failed;
                self.ui.show_browser(id);
            }
            browser::Step::Answer(values) => self.browser_answer(id, values, c).await,
        }
    }

    /// V46: a callback answers only the pending GP browser login, while its prompt is open.
    async fn callback(&mut self, payload: &str, c: &mut Client) {
        let id = match &self.browser {
            // Only once the browser was sent (V46): not while starting, never after a key mismatch.
            Some(b)
                if b.gp
                    && matches!(
                        b.state,
                        browser::State::Waiting | browser::State::NoOpener | browser::State::Failed
                    )
                    && self.open.contains_key(&b.prompt) =>
            {
                b.prompt.clone()
            }
            _ => {
                eprintln!(
                    "browser: callback dropped, no browser login waits (len={})",
                    payload.len()
                );
                return;
            }
        };
        match saml::gp_callback(payload) {
            saml::Callback::Ok(r) => self.browser_answer(&id, r.answer(), c).await,
            saml::Callback::Failed => {
                if let Some(b) = self.browser.as_mut() {
                    b.state = browser::State::Failed;
                }
                self.ui.show_browser(&id);
            }
            saml::Callback::Invalid => {
                eprintln!("browser: callback not understood (len={})", payload.len());
            }
        }
    }

    async fn browser_answer(&mut self, id: &PromptId, values: AnswerValues, c: &mut Client) {
        // Answered → `answer` closes every window of the prompt, this one too.
        if self.answer(id, values, c).await.is_empty() {
            self.browser = None;
        } else if let Some(b) = self.browser.as_mut().filter(|b| b.prompt == *id) {
            b.state = browser::State::Failed;
            self.ui.show_browser(id);
        }
    }

    fn browser_view(&self, id: &PromptId) -> Option<browser::View> {
        let b = self.browser.as_ref().filter(|b| b.prompt == *id)?;
        let o = self.open.get(id)?;
        let host = saml::target(&o.info)?.server.host().to_owned();
        Some(browser::View {
            title: o.profile.clone(),
            host,
            state: b.state,
            url: (b.state == browser::State::NoOpener)
                .then(|| b.url.as_ref().map(Url::to_string))
                .flatten(),
            expires_in_s: o
                .deadline
                .saturating_duration_since(Instant::now())
                .as_secs(),
        })
    }

    fn browser_action(&mut self, id: &PromptId, action: browser::Action) {
        let Some(b) = self.browser.as_ref().filter(|b| b.prompt == *id) else {
            return;
        };
        match action {
            // A wrong key stays wrong: no new attempt from this window (V36).
            browser::Action::Again if b.state == browser::State::KeyMismatch => {}
            // Still waiting: the same page again; the login (and Forti's 8020 listener) runs on.
            browser::Action::Again
                if matches!(b.state, browser::State::Waiting | browser::State::NoOpener)
                    && b.url.is_some() =>
            {
                let url = b.url.clone().expect("checked");
                let opened = self.ui.open_url(&url);
                if let Some(b) = self.browser.as_mut() {
                    b.state = if opened {
                        browser::State::Waiting
                    } else {
                        browser::State::NoOpener
                    };
                }
            }
            // Ended (failed) or not yet sent: a fresh login. The old task is dropped first.
            browser::Action::Again => {
                self.browser = None;
                self.show(id);
            }
            browser::Action::Window if b.state == browser::State::KeyMismatch => {}
            browser::Action::Window => {
                self.browser = None;
                self.ui.close_browser(id);
                self.show_window(id);
            }
            browser::Action::NotNow => {
                self.browser = None;
                self.ui.close_browser(id);
            }
        }
    }

    fn fill(&mut self, id: &PromptId) {
        self.vault_job(id, Job::Fill);
    }

    /// Runs a job that answers with `Filled`, at most one at a time per prompt.
    fn vault_job(&mut self, id: &PromptId, job: fn(PromptInfo) -> Job) {
        let Some(o) = self.open.get_mut(id) else {
            return;
        };
        if o.filling {
            return;
        }
        o.filling = true;
        let offers = &mut self.offers;
        let vault = self.vaults.entry(o.info.tunnel.clone()).or_insert_with(|| {
            let mine = offers.remove(&o.profile).unwrap_or_default();
            VaultThread::spawn(
                o.profile.clone(),
                self.stores.clone(),
                self.tx.clone(),
                mine,
            )
        });
        vault.send(job(o.info.clone()));
    }

    async fn filled(&mut self, id: &PromptId, fill: Fill, has_store: bool, c: &mut Client) {
        let Some(o) = self.open.get_mut(id) else {
            return;
        };
        o.filling = false;
        o.has_store = has_store;
        let silent = o.auto && fill.is_silent();
        o.fill = Some(fill);
        let waiting = std::mem::take(&mut o.waiting);
        for w in waiting {
            let _ = w.send(o.view());
        }
        if silent {
            // Once only: a refused or lost answer goes to the user.
            o.auto = false;
            if self.answer(id, AnswerValues::default(), c).await.is_empty() {
                return;
            }
            if let Some(o) = self.open.get_mut(id) {
                o.show = true;
                if o.fill.is_some() {
                    self.show(id);
                }
            }
        } else if o.show {
            self.show(id);
        }
    }

    async fn submit(&mut self, id: &PromptId, s: &Submitted, c: &mut Client) -> Vec<String> {
        let Some(o) = self.open.get_mut(id) else {
            return vec!["This prompt is closed.".into()];
        };
        let Some(fill) = o.fill.as_ref() else {
            return vec!["Not ready yet; try again.".into()];
        };
        if o.view().is_some_and(|v| v.refused.is_some()) {
            return vec!["This prompt cannot be answered here.".into()];
        }
        let typed = match form::typed(fill, s) {
            Ok(t) => t,
            Err(errors) => return errors,
        };
        if o.has_store
            && fill.asks_reusable()
            && let Some(v) = self.vaults.get(&o.info.tunnel)
        {
            v.send(Job::Save(s.save));
        }
        self.answer(id, typed, c).await
    }

    /// Sends the answer; empty = accepted by the Daemon.
    async fn answer(&mut self, id: &PromptId, typed: AnswerValues, c: &mut Client) -> Vec<String> {
        let Some(o) = self.open.get_mut(id) else {
            return vec!["This prompt is closed.".into()];
        };
        let Some(fill) = o.fill.as_ref() else {
            return vec!["Not ready yet; try again.".into()];
        };
        let mut values = fill.values.clone();
        values
            .0
            .extend(typed.0.iter().map(|(k, v)| (k.clone(), v.clone())));
        let r = c
            .request(Command::Answer {
                prompt: id.clone(),
                values,
            })
            .await;
        match r {
            Ok(_) => {
                if let (Some(fill), Some(v)) = (o.fill.take(), self.vaults.get(&o.info.tunnel)) {
                    v.send(Job::Answered(fill, typed));
                }
                let (tunnel, profile) = (o.info.tunnel.clone(), o.profile.clone());
                // Stays known until its `prompt_closed`, so it is not raised again.
                o.show = false;
                self.mark_answered(tunnel, &profile);
                self.ui.close_prompt(id);
                Vec::new()
            }
            Err(ClientError::Api(e)) if e.code == ErrorCode::AnswerInvalid => {
                o.errors = e.errors.iter().map(|s| clean(s)).collect();
                let errors = o.errors.clone();
                o.fill = None;
                o.show = true;
                // Ask everything, saved values included.
                self.vault_job(id, Job::AskAll);
                errors
            }
            Err(ClientError::Api(e))
                if matches!(e.code, ErrorCode::PromptClosed | ErrorCode::NoSuchPrompt) =>
            {
                self.closed(id);
                vec!["The prompt closed before the answer arrived.".into()]
            }
            Err(ClientError::Disconnected) => {
                vec!["Connection lost; the answer may not have arrived. Try again.".into()]
            }
            Err(e) => vec![clean(&e.to_string())],
        }
    }

    fn mark_answered(&mut self, tunnel: TunnelId, profile: &str) {
        if let Some(w) = self.status.get_mut(profile)
            && w.tunnel.as_ref() == Some(&tunnel)
        {
            w.watch.answered = true;
        }
        self.answered.insert(tunnel);
    }

    fn closed(&mut self, id: &PromptId) {
        if self.browser.as_ref().is_some_and(|b| b.prompt == *id) {
            self.browser = None;
        }
        if self.open.remove(id).is_some() {
            self.ui.close_prompt(id);
        }
    }
}

#[cfg(test)]
mod tests;
