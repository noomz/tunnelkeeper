//! `connect <profile>` (§C.api CLI line): starts a Tunnel, answers only the
//! prompts its own `connect` raised, exits 0 once the Tunnel is `up` and
//! non-zero when it fails or is removed. Ctrl-C detaches: the socket closes,
//! the Tunnel goes on (V24), and the id + `disconnect` line are printed.
//!
//! Saved credentials (§C.secret, V33): a prompt whose every field is saved
//! and fresh is answered without asking; otherwise only the missing or
//! stale fields are asked. Typed values are written to the keychain once
//! the Tunnel is up, never before, and never `one_time` ones.

use std::collections::HashSet;
use std::path::Path;
use std::process::ExitCode;
use std::time::Duration;

use tokio::signal::unix::{SignalKind, signal};
use tokio::task::block_in_place;
use tunnelkeeper_api::wire::{
    AnswerValues, Command, Event, PromptField, PromptId, PromptInfo, PromptKind, PromptOutcome,
    TunnelId, TunnelInfo, TunnelState,
};
use tunnelkeeper_api::{ClientError, ErrorCode, Mirror, Update};
use tunnelkeeper_import::{Pkcs12Error, pkcs12_to_pem};
use tunnelkeeper_keychain::{Fill, Vault};
use zeroize::Zeroizing;

use super::status::wire;
use super::term::{self, Line, Reader, sanitize};
use super::{keychain, reach};

/// Exit code after Ctrl-C detached.
pub const DETACHED: u8 = 130;
/// Consecutive failed re-attaches before giving up on the Daemon.
const REATTACH_TRIES: u32 = 15;

/// How a connect treats saved credentials.
#[derive(Default)]
pub struct Options {
    /// `--save` / `--no-save`; None = ask (tty) or the default, save.
    pub save: Option<bool>,
    /// Values from `profile import`, by keychain field name.
    pub offers: Vec<(String, Zeroizing<String>)>,
}

pub async fn connect(socket: &Path, profile: String, opts: Options) -> ExitCode {
    let mut client = match reach::attach(socket).await {
        Ok(c) => c,
        Err(code) => return code,
    };
    let mut vault = Vault::new(profile.clone(), keychain::store());
    if let Some(save) = opts.save {
        vault.set_save(save);
    }
    for (field, value) in opts.offers {
        vault.offer(&field, value);
    }
    let mut reader = Reader::spawn();
    // Installed here, not at first poll as `tokio::signal::ctrl_c()` does: a
    // request that ends on its first poll would leave SIGINT killing the CLI
    // until the next `select!`, after "connecting to" (T59).
    let mut sigint = match signal(SignalKind::interrupt()) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("tunnelkeeper: connect {profile}: cannot handle Ctrl-C: {e}");
            return ExitCode::FAILURE;
        }
    };
    let reply = tokio::select! {
        r = client.request(Command::Connect { profile: profile.clone() }) => r,
        _ = sigint.recv() => {
            println!("Detached before the Daemon answered; see `tunnelkeeper status`.");
            return ExitCode::from(DETACHED);
        }
    };
    let id = match reply {
        Ok(r) => match r.tunnel {
            Some(id) => id,
            None => {
                eprintln!("tunnelkeeper: connect {profile}: reply without a Tunnel id");
                return ExitCode::FAILURE;
            }
        },
        Err(e) => {
            eprintln!("tunnelkeeper: connect {profile}: {e}");
            return ExitCode::FAILURE;
        }
    };
    eprintln!("{id}: connecting to {profile}");
    let mut s = Session::new(id, profile, vault);
    // Its first `tunnel` event may come before or after the reply.
    if let Some(code) = s.sync(client.mirror(), &mut reader, false) {
        return code;
    }
    let mut lost = 0;
    loop {
        // Answers ready without the user (saved values).
        while let Some((prompt, values)) = s.send.take() {
            let r = client.request(Command::Answer { prompt, values }).await;
            s.on_answer(r.map(|_| ()), client.mirror(), &mut reader);
        }
        tokio::select! {
            _ = sigint.recv() => return s.detach(),
            u = client.next_update() => {
                let done = match u {
                    Ok(Update::Event(e)) => {
                        lost = 0;
                        s.on_event(e, client.mirror(), &mut reader)
                    }
                    Ok(Update::Resynced) => {
                        lost = 0;
                        s.sync(client.mirror(), &mut reader, true)
                    }
                    Err(e) => {
                        lost += 1;
                        if lost == 1 {
                            eprintln!("{}: lost the Daemon ({e}); retrying", s.id);
                        }
                        if lost >= REATTACH_TRIES {
                            eprintln!("{}: Daemon unreachable; see `tunnelkeeper status` later", s.id);
                            return ExitCode::FAILURE;
                        }
                        tokio::time::sleep(Duration::from_secs(1)).await;
                        None
                    }
                };
                if let Some(code) = done {
                    return code;
                }
            }
            Some((tag, line)) = reader.recv() => {
                let Some((prompt, values)) = s.on_line(tag, line, &mut reader) else {
                    continue;
                };
                let r = client.request(Command::Answer { prompt, values }).await;
                s.on_answer(r.map(|_| ()), client.mirror(), &mut reader);
            }
        }
    }
}

struct Active {
    prompt: PromptInfo,
    /// What the keychain / import offers answer; taken when the answer is
    /// accepted, to record it.
    fill: Option<Fill>,
    /// Fields the user types, in order.
    ask: Vec<PromptField>,
    /// Values answered without the user.
    filled: AnswerValues,
    typed: AnswerValues,
    /// A PKCS#12 bundle read for the `cert` field, waiting for its password.
    p12: Option<Zeroizing<Vec<u8>>>,
    /// Waiting for the answer to the save question.
    asking_save: bool,
    /// Pending read, if any.
    tag: Option<u64>,
    /// Answer accepted; waiting for `prompt_closed`.
    sent: bool,
}

impl Active {
    fn next_field(&self) -> Option<PromptField> {
        self.ask
            .iter()
            .find(|f| !self.typed.0.contains_key(&f.name))
            .cloned()
    }

    fn values(&self) -> AnswerValues {
        let mut v = self.filled.clone();
        v.0.extend(self.typed.0.iter().map(|(k, v)| (k.clone(), v.clone())));
        v
    }

    fn reset_typed(&mut self) {
        self.typed = AnswerValues::default();
        self.p12 = None;
        self.asking_save = false;
    }
}

struct Session {
    id: TunnelId,
    profile: String,
    vault: Vault,
    last: Option<TunnelState>,
    active: Option<Active>,
    /// An answer ready to send without the user.
    send: Option<(PromptId, AnswerValues)>,
    /// Own prompts already handled, so a lagging mirror never re-asks them.
    done: HashSet<PromptId>,
    /// Read left pending by a prompt that closed meanwhile. The reader
    /// thread serves reads in order, so the next prompt is shown only after
    /// this line comes back (and is dropped): else the user's answer to it
    /// would land in the old read, maybe with echo on for a secret.
    stale: Option<u64>,
}

impl Session {
    fn new(id: TunnelId, profile: String, vault: Vault) -> Self {
        Self {
            id,
            profile,
            vault,
            last: None,
            active: None,
            send: None,
            done: HashSet::new(),
            stale: None,
        }
    }

    fn detach(&self) -> ExitCode {
        term::restore();
        println!();
        println!("{} detached; the Tunnel keeps going.", self.id);
        println!("Disconnect with: tunnelkeeper disconnect {}", self.id);
        if self.vault.has_held() {
            eprintln!("Credentials entered here are not saved: the Tunnel was not up yet.");
        }
        ExitCode::from(DETACHED)
    }

    fn warn(&mut self) {
        for w in self.vault.take_warnings() {
            eprintln!("{}: {w}", self.id);
        }
    }

    /// After the connect reply or a resync: re-read Tunnel and prompts from
    /// the mirror. Missing after a resync = removed meanwhile.
    fn sync(&mut self, m: &Mirror, reader: &mut Reader, resynced: bool) -> Option<ExitCode> {
        match m.tunnel(&self.id).cloned() {
            Some(t) => {
                if let Some(code) = self.on_tunnel(&t) {
                    return Some(code);
                }
            }
            None if resynced => {
                eprintln!("{}: Tunnel is gone (Daemon restarted?)", self.id);
                block_in_place(|| self.vault.failed(None));
                return Some(ExitCode::FAILURE);
            }
            None => {}
        }
        let open = |a: &Active| m.prompt(&a.prompt.id).is_some();
        if self.active.as_ref().is_some_and(|a| !open(a)) {
            self.close(None, reader);
        }
        self.next_prompt(m, reader);
        None
    }

    fn on_event(&mut self, e: Event, m: &Mirror, reader: &mut Reader) -> Option<ExitCode> {
        match e {
            Event::Tunnel(t) if t.id == self.id => return self.on_tunnel(&t),
            Event::TunnelRemoved { id, reason } if id == self.id => {
                eprintln!("{id}: removed ({})", sanitize(&reason));
                block_in_place(|| self.vault.failed(None));
                return Some(ExitCode::FAILURE);
            }
            Event::Prompt(p)
                if self.active.is_none() && m.is_own(&p) && !self.done.contains(&p.id) =>
            {
                self.start(p, reader);
            }
            Event::PromptClosed { id, outcome, .. }
                if self.active.as_ref().is_some_and(|a| a.prompt.id == id) =>
            {
                self.close(Some(outcome), reader);
                self.next_prompt(m, reader);
            }
            _ => {}
        }
        None
    }

    fn on_tunnel(&mut self, t: &TunnelInfo) -> Option<ExitCode> {
        if self.last == Some(t.state) && t.state != TunnelState::Reconnecting {
            return None;
        }
        self.last = Some(t.state);
        match t.state {
            TunnelState::Up => {
                term::restore();
                let via = t
                    .gateway
                    .as_deref()
                    .map(|g| format!(" via {}", sanitize(g)))
                    .unwrap_or_default();
                println!("{} up: {}{via}", t.id, t.profile);
                println!("Disconnect with: tunnelkeeper disconnect {}", t.id);
                // No terminal to ask on: save only with --save (B25).
                if !self.vault.save_decided() && !term::stdin_is_tty() {
                    if self.vault.has_held() && self.vault.has_store() {
                        eprintln!(
                            "Not saved (stdin is not a terminal); `tunnelkeeper connect --save {}` saves what you type",
                            self.profile
                        );
                    }
                    self.vault.set_save(false);
                }
                let saved = block_in_place(|| self.vault.up());
                self.warn();
                if !saved.is_empty() {
                    eprintln!(
                        "Saved {} for {} in your {}; remove with: tunnelkeeper forget {}",
                        saved.join(", "),
                        self.profile,
                        keychain::name(),
                        self.profile
                    );
                }
                Some(ExitCode::SUCCESS)
            }
            TunnelState::Failed => {
                let reason = t
                    .reason
                    .as_ref()
                    .map(wire)
                    .unwrap_or_else(|| "unknown".into());
                eprintln!("{}: failed: {reason}", t.id);
                block_in_place(|| self.vault.failed(t.reason));
                self.warn();
                Some(ExitCode::FAILURE)
            }
            TunnelState::Reconnecting => {
                let attempt = t
                    .attempt
                    .map(|a| format!(", attempt {a}"))
                    .unwrap_or_default();
                let retry = t
                    .retry_in_s
                    .map(|s| format!(", retry in {s}s"))
                    .unwrap_or_default();
                eprintln!("{}: reconnecting{attempt}{retry}", t.id);
                None
            }
            // The prompt shows itself.
            TunnelState::NeedsInput => None,
            s => {
                eprintln!("{}: {}", t.id, wire(&s));
                None
            }
        }
    }

    fn next_prompt(&mut self, m: &Mirror, reader: &mut Reader) {
        if self.active.is_some() {
            return;
        }
        let next = m
            .prompts()
            .find(|p| m.is_own(p) && !self.done.contains(&p.id))
            .cloned();
        if let Some(p) = next {
            self.start(p, reader);
        }
    }

    fn start(&mut self, p: PromptInfo, reader: &mut Reader) {
        let fill = block_in_place(|| self.vault.fill(&p));
        self.warn();
        let silent = fill.is_silent();
        self.active = Some(Active {
            ask: fill.ask.clone(),
            filled: fill.values.clone(),
            fill: Some(fill),
            prompt: p,
            typed: AnswerValues::default(),
            p12: None,
            asking_save: false,
            tag: None,
            sent: false,
        });
        if silent {
            let a = self.active.as_ref().expect("just set");
            eprintln!(
                "{}: {}: using saved credentials",
                self.id,
                title(a.prompt.kind)
            );
            self.send = Some((a.prompt.id.clone(), a.values()));
            return;
        }
        if self.stale.is_none() {
            self.show(reader);
        }
    }

    /// Prints the active prompt and asks its first field.
    fn show(&mut self, reader: &mut Reader) {
        let Some(mut a) = self.active.take() else {
            return;
        };
        // Answered without the user (or already sent): nothing to show,
        // and no read that a later secret could land in.
        if a.sent || (a.ask.is_empty() && !a.filled.0.is_empty()) {
            self.active = Some(a);
            return;
        }
        eprintln!("{}: {}", self.id, title(a.prompt.kind));
        if a.prompt.kind == PromptKind::Saml {
            match a.prompt.login_url.as_deref() {
                Some(u) if u.starts_with("https://") => {
                    eprintln!("Log in at: {}", sanitize(u));
                    eprintln!("then paste the session cookie it gives you.");
                }
                _ => {
                    // V32: only https login pages; leave the prompt to time out.
                    eprintln!(
                        "Refusing a SAML login URL that is not https; the prompt stays open."
                    );
                    self.active = Some(a);
                    return;
                }
            }
        }
        for f in &a.prompt.fields {
            if let Some(v) = a.filled.0.get(&f.name) {
                let shown = if f.secret || f.blob {
                    "(saved)".to_owned()
                } else {
                    format!("{} (saved)", sanitize(v))
                };
                eprintln!("{}: {shown}", label(f));
            }
        }
        ask(&mut a, reader);
        self.active = Some(a);
    }

    /// One line read; returns a full answer once every field is filled.
    fn on_line(
        &mut self,
        tag: u64,
        line: Line,
        reader: &mut Reader,
    ) -> Option<(PromptId, AnswerValues)> {
        if self.stale == Some(tag) {
            self.stale = None;
            self.show(reader);
            return None;
        }
        if self.active.as_ref()?.tag != Some(tag) {
            return None;
        }
        let mut a = self.active.take()?;
        a.tag = None;
        let out = self.on_line_active(&mut a, line, reader);
        self.active = Some(a);
        out
    }

    fn on_line_active(
        &mut self,
        a: &mut Active,
        line: Line,
        reader: &mut Reader,
    ) -> Option<(PromptId, AnswerValues)> {
        let line = match line {
            Ok(l) => l,
            Err(e) => {
                eprintln!("stdin: {e}; the prompt stays open for another Client");
                return None;
            }
        };
        if a.asking_save {
            let Some(save) = keychain::yes_no(&line) else {
                eprintln!("(answer y or n)");
                ask(a, reader);
                return None;
            };
            self.vault.set_save(save);
            a.asking_save = false;
            return Some((a.prompt.id.clone(), a.values()));
        }
        if let Some(bundle) = a.p12.take() {
            match pkcs12_to_pem(&bundle, &line) {
                Ok(c) => {
                    a.typed.0.insert("cert".into(), c.cert.to_string());
                    a.typed.0.insert("key".into(), c.key.to_string());
                }
                Err(Pkcs12Error::WrongPassword) => {
                    eprintln!("Wrong password; try again.");
                    a.p12 = Some(bundle);
                    ask(a, reader);
                    return None;
                }
                Err(e) => {
                    eprintln!("{e}");
                    ask(a, reader);
                    return None;
                }
            }
        } else {
            let Some(f) = a.next_field() else {
                // No fields (notice): Enter acknowledges.
                return Some((a.prompt.id.clone(), a.values()));
            };
            let value = if f.blob {
                match read_blob(&f, a, &line) {
                    Blob::Pem(v) => v,
                    Blob::Pkcs12(bundle) => {
                        a.p12 = Some(bundle);
                        ask(a, reader);
                        return None;
                    }
                    Blob::Retry => {
                        ask(a, reader);
                        return None;
                    }
                }
            } else {
                line
            };
            if value.is_empty() {
                eprintln!("(empty; try again)");
                ask(a, reader);
                return None;
            }
            a.typed.0.insert(f.name.clone(), value.to_string());
        }
        if a.next_field().is_some() {
            ask(a, reader);
            return None;
        }
        let reusable = a.fill.as_ref().is_some_and(Fill::asks_reusable);
        if reusable && !self.vault.save_decided() && self.vault.has_store() && term::stdin_is_tty()
        {
            a.asking_save = true;
            ask(a, reader);
            return None;
        }
        Some((a.prompt.id.clone(), a.values()))
    }

    fn on_answer(&mut self, r: Result<(), ClientError>, m: &Mirror, reader: &mut Reader) {
        let Some(a) = self.active.as_mut() else {
            return;
        };
        match r {
            Ok(()) => {
                a.sent = true;
                if let Some(fill) = a.fill.take() {
                    let typed = a.typed.clone();
                    block_in_place(|| self.vault.answered(fill, &typed));
                }
            }
            Err(ClientError::Api(e)) if e.code == ErrorCode::AnswerInvalid => {
                eprintln!("Answer refused:");
                for err in &e.errors {
                    eprintln!("  {}", sanitize(err));
                }
                // Ask everything, saved values included.
                let fill = self.vault.ask_all(&a.prompt);
                a.ask = fill.ask.clone();
                a.filled = AnswerValues::default();
                a.fill = Some(fill);
                a.reset_typed();
                eprintln!("{}: {}", self.id, title(a.prompt.kind));
                ask(a, reader);
            }
            Err(ClientError::Api(e))
                if matches!(e.code, ErrorCode::PromptClosed | ErrorCode::NoSuchPrompt) =>
            {
                eprintln!("The prompt closed before the answer arrived.");
                self.done.insert(a.prompt.id.clone());
                self.active = None;
                self.next_prompt(m, reader);
            }
            Err(ClientError::Disconnected) => {
                // Not marked done: if it is still open after resync, ask again.
                eprintln!("Connection lost; the answer may not have arrived.");
                self.active = None;
            }
            Err(e) => {
                eprintln!("Answer failed: {e}");
                self.done.insert(a.prompt.id.clone());
                self.active = None;
                self.next_prompt(m, reader);
            }
        }
    }

    /// The active prompt closed: `outcome` from its event, or None when it
    /// vanished across a resync.
    fn close(&mut self, outcome: Option<PromptOutcome>, _reader: &mut Reader) {
        let Some(a) = self.active.take() else {
            return;
        };
        self.done.insert(a.prompt.id.clone());
        if self.send.as_ref().is_some_and(|(id, _)| *id == a.prompt.id) {
            self.send = None;
        }
        // A read still pending is parked whatever happened to the prompt:
        // the next prompt waits for its line.
        if a.tag.is_some() {
            self.stale = a.tag;
        }
        if a.sent {
            return;
        }
        let why = match outcome {
            Some(PromptOutcome::Answered) => "answered by another Client",
            Some(PromptOutcome::Timeout) => "timed out",
            Some(PromptOutcome::Cancelled) => "cancelled",
            None => "closed",
        };
        if a.tag.is_some() {
            eprintln!();
            eprintln!("Prompt {why}; press Enter to continue.");
        } else {
            eprintln!("Prompt {why}.");
        }
    }
}

enum Blob {
    Pem(Zeroizing<String>),
    /// A PKCS#12 bundle for the `cert` field; its password comes next.
    Pkcs12(Zeroizing<Vec<u8>>),
    Retry,
}

/// A certificate prompt field: a PEM file, or for `cert` (with a `key`
/// field to fill too) a `.p12`/`.pfx` bundle.
fn read_blob(f: &PromptField, a: &Active, path: &str) -> Blob {
    let bytes = match std::fs::read(path) {
        Ok(b) => Zeroizing::new(b),
        Err(e) => {
            eprintln!("{}: {e}", sanitize(path));
            return Blob::Retry;
        }
    };
    if let Ok(text) = std::str::from_utf8(&bytes)
        && text.contains("-----BEGIN ")
    {
        return Blob::Pem(Zeroizing::new(text.to_owned()));
    }
    if f.name == "cert" && a.ask.iter().any(|k| k.name == "key") {
        return Blob::Pkcs12(bytes);
    }
    eprintln!("{}: not a PEM file", sanitize(path));
    Blob::Retry
}

fn label(f: &PromptField) -> String {
    sanitize(f.label.as_deref().unwrap_or(&f.name))
}

/// Asks the active prompt's next question: the save question, a PKCS#12
/// password, the next field, or an Enter for a notice.
fn ask(a: &mut Active, reader: &mut Reader) {
    if a.asking_save {
        term::ask(&format!(
            "Save in {} after it works? [Y/n]",
            keychain::name()
        ));
        a.tag = Some(reader.request(false));
        return;
    }
    if a.p12.is_some() {
        term::ask("PKCS#12 password");
        a.tag = Some(reader.request(true));
        return;
    }
    let Some(f) = a.next_field() else {
        term::ask("Press Enter to dismiss");
        a.tag = Some(reader.request(false));
        return;
    };
    if f.blob {
        let hint = if f.name == "cert" {
            "path to PEM or .p12 file"
        } else {
            "path to PEM file"
        };
        term::ask(&format!("{} ({hint})", label(&f)));
        a.tag = Some(reader.request(false));
    } else {
        term::ask(&label(&f));
        a.tag = Some(reader.request(f.secret));
    }
}

fn title(kind: PromptKind) -> &'static str {
    match kind {
        PromptKind::Password => "password needed",
        PromptKind::Xauth => "XAuth login",
        PromptKind::Psk => "pre-shared key needed",
        PromptKind::Passphrase => "private key passphrase needed",
        PromptKind::Certificate => "client certificate needed",
        PromptKind::Otp => "one-time code needed",
        PromptKind::Saml => "SAML login needed",
        PromptKind::Notice => "notice",
    }
}
