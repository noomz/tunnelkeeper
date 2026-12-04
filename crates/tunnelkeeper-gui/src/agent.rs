//! The GUI's Client of the Daemon API (§C.gui, I.api): one task owns the socket, the prompts it
//! shows and the saved credentials. Menu clicks and windows reach it as [`Cmd`]s.
//!
//! Saved credentials (V33): one [`Vault`] per Tunnel on its own thread, because keychain calls
//! block and may show a system dialog; its jobs run in order. Saved values answer a prompt without
//! the user only when this GUI's own connect raised it; any other prompt waits for a submit.

use std::collections::BTreeMap;
use std::io::ErrorKind;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::mpsc as std_mpsc;
use std::time::Duration;

use tokio::sync::{mpsc, oneshot};
use tokio::time::Instant;
use tunnelkeeper_api::reach::{Os, hint, membership};
use tunnelkeeper_api::wire::{
    AnswerValues, Command, Event, FailReason, PromptId, PromptInfo, TunnelId, TunnelInfo,
    TunnelState,
};
use tunnelkeeper_api::{Client, ClientError, ErrorCode, Mirror, Update};
use tunnelkeeper_keychain::{Fill, Store, Vault};

use crate::form::{self, Submitted, View};
use crate::model::{Link, Note, Tracker, clean, profile_of, prompt_name};
use crate::saml;

/// What the task shows. Calls must not block.
pub trait Ui: Send + 'static {
    fn render(&self, link: &Link, mirror: Option<&Mirror>);
    fn notify(&self, note: Note);
    /// Open (or raise) the window of a prompt, with focus.
    fn show_prompt(&self, id: &PromptId);
    /// Open (or raise) the built-in SAML window of a prompt (T32).
    fn show_saml(&self, id: &PromptId, title: &str, target: &saml::Target);
    fn close_prompt(&self, id: &PromptId);
}

/// What this Client can host (V27: grants nothing).
const CAPS: [&str; 1] = ["saml"];

pub type Stores = Arc<dyn Fn() -> Option<Box<dyn Store>> + Send + Sync>;

pub enum Cmd {
    Connect(String),
    Disconnect(TunnelId),
    OpenPrompt(PromptId),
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
}

/// Wait between attempts to reach the Daemon.
const RETRY: Duration = Duration::from_secs(2);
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
    fn spawn(profile: String, stores: Stores, out: mpsc::UnboundedSender<Cmd>) -> Self {
        let (tx, rx) = std_mpsc::channel();
        std::thread::spawn(move || {
            let mut vault = Vault::new(profile.clone(), stores());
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
        }
    }

    /// Runs until every command sender is gone.
    pub async fn run(mut self, mut rx: mpsc::UnboundedReceiver<Cmd>) {
        let mut client: Option<Client> = None;
        self.ui.render(&self.link, None);
        loop {
            let Some(c) = client.as_mut() else {
                let connect = Client::connect(self.socket.clone(), CAPS.map(String::from).to_vec());
                match tokio::time::timeout(ATTACH_TIMEOUT, connect).await {
                    Ok(Ok(c)) => {
                        self.link = Link::Up;
                        self.tracker.attach(c.mirror());
                        let c = client.insert(c);
                        self.prompts(c.mirror());
                        self.ui.render(&self.link, Some(c.mirror()));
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
            tokio::select! {
                cmd = rx.recv() => {
                    let Some(cmd) = cmd else { return };
                    self.command(cmd, c).await;
                }
                u = c.next_update() => match u {
                    Ok(Update::Event(e)) => self.event(e, c).await,
                    Ok(Update::Resynced) => self.resynced(c.mirror()),
                    Err(e) => {
                        self.down(&e, Some(c.mirror()));
                        tokio::time::sleep(RETRY).await;
                        continue;
                    }
                },
            }
            self.ui.render(&self.link, Some(c.mirror()));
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
        self.ui.render(&self.link, m);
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
                    Some(Cmd::Submit(_, _, reply) | Cmd::SamlResult(_, _, reply)) => {
                        let _ = reply.send(vec!["The Daemon is not reachable.".into()]);
                    }
                    Some(_) => {}
                }
            }
        }
    }

    async fn command(&mut self, cmd: Cmd, c: &mut Client) {
        match cmd {
            Cmd::Connect(profile) => {
                let r = c
                    .request(Command::Connect {
                        profile: profile.clone(),
                    })
                    .await;
                if let Err(e) = r {
                    self.ui
                        .notify(Note::Refused(profile, clean(&e.to_string())));
                }
            }
            Cmd::Disconnect(id) => {
                let profile = profile_of(c.mirror(), &id);
                self.tracker.asked(&id);
                if let Err(e) = c.request(Command::Disconnect { tunnel: id }).await {
                    self.ui
                        .notify(Note::Refused(profile, clean(&e.to_string())));
                }
            }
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
            Event::PromptClosed { id, .. } => self.closed(&id),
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
            self.ui.notify(n);
        }
        self.settle(t);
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
            self.ui.notify(n);
        }
        if let Some(v) = self.vaults.remove(id) {
            v.send(Job::Failed(None));
        }
    }

    fn resynced(&mut self, m: &Mirror) {
        self.link = Link::Up;
        for n in self.tracker.resync(m) {
            self.ui.notify(n);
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
            self.settle(t);
        }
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
        if !focus {
            self.ui.notify(Note::Prompt(profile.clone(), p.kind));
        }
        let id = p.id.clone();
        let open = Open {
            profile,
            deadline: Instant::now() + Duration::from_secs(p.expires_in_s.into()),
            auto: m.is_own(&p),
            info: p,
            fill: None,
            has_store: false,
            show: focus,
            filling: false,
            errors: Vec::new(),
            waiting: Vec::new(),
        };
        self.open.insert(id.clone(), open);
        if focus {
            self.fill(&id);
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
        if o.fill.is_some() {
            self.show(id);
        } else {
            self.fill(id);
        }
    }

    /// SAML prompts with a usable `saml_server` get the built-in window, others the form.
    fn show(&self, id: &PromptId) {
        let Some(o) = self.open.get(id) else {
            return;
        };
        match saml::target(&o.info) {
            Some(t) => {
                let title = format!("{}: {}", o.profile, prompt_name(o.info.kind));
                self.ui.show_saml(id, &title, &t);
            }
            None => self.ui.show_prompt(id),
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
        let vault = self.vaults.entry(o.info.tunnel.clone()).or_insert_with(|| {
            VaultThread::spawn(o.profile.clone(), self.stores.clone(), self.tx.clone())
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
                // Stays known until its `prompt_closed`, so it is not raised again.
                o.show = false;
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

    fn closed(&mut self, id: &PromptId) {
        if self.open.remove(id).is_some() {
            self.ui.close_prompt(id);
        }
    }
}

#[cfg(test)]
mod tests;
