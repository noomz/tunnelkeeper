//! `connect <profile>` (§C.api CLI line): starts a Tunnel, answers only the
//! prompts its own `connect` raised, exits 0 once the Tunnel is `up` and
//! non-zero when it fails or is removed. Ctrl-C detaches: the socket closes,
//! the Tunnel goes on (V24), and the id + `disconnect` line are printed.

use std::collections::HashSet;
use std::path::Path;
use std::process::ExitCode;
use std::time::Duration;

use tunnelkeeper_api::wire::{
    AnswerValues, Command, Event, PromptId, PromptInfo, PromptKind, PromptOutcome, TunnelId,
    TunnelInfo, TunnelState,
};
use tunnelkeeper_api::{ClientError, ErrorCode, Mirror, Update};
use zeroize::Zeroizing;

use super::reach;
use super::status::wire;
use super::term::{self, Line, Reader, sanitize};

/// Exit code after Ctrl-C detached.
pub const DETACHED: u8 = 130;
/// Consecutive failed re-attaches before giving up on the Daemon.
const REATTACH_TRIES: u32 = 15;

pub async fn connect(socket: &Path, profile: String) -> ExitCode {
    let mut client = match reach::attach(socket).await {
        Ok(c) => c,
        Err(code) => return code,
    };
    let mut reader = Reader::spawn();
    let ctrl_c = tokio::signal::ctrl_c();
    tokio::pin!(ctrl_c);
    let reply = tokio::select! {
        r = client.request(Command::Connect { profile: profile.clone() }) => r,
        _ = &mut ctrl_c => {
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
    let mut s = Session::new(id);
    // Its first `tunnel` event may come before or after the reply.
    if let Some(code) = s.sync(client.mirror(), &mut reader, false) {
        return code;
    }
    let mut lost = 0;
    loop {
        tokio::select! {
            _ = &mut ctrl_c => return s.detach(),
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
    field: usize,
    values: AnswerValues,
    /// Pending read, if any.
    tag: Option<u64>,
    /// Answer accepted; waiting for `prompt_closed`.
    sent: bool,
}

struct Session {
    id: TunnelId,
    last: Option<TunnelState>,
    active: Option<Active>,
    /// Own prompts already handled, so a lagging mirror never re-asks them.
    done: HashSet<PromptId>,
    /// Read left pending by a prompt that closed meanwhile. The reader
    /// thread serves reads in order, so the next prompt is shown only after
    /// this line comes back (and is dropped): else the user's answer to it
    /// would land in the old read, maybe with echo on for a secret.
    stale: Option<u64>,
}

impl Session {
    fn new(id: TunnelId) -> Self {
        Self {
            id,
            last: None,
            active: None,
            done: HashSet::new(),
            stale: None,
        }
    }

    fn detach(&self) -> ExitCode {
        term::restore();
        println!();
        println!("{} detached; the Tunnel keeps going.", self.id);
        println!("Disconnect with: tunnelkeeper disconnect {}", self.id);
        ExitCode::from(DETACHED)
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
                Some(ExitCode::SUCCESS)
            }
            TunnelState::Failed => {
                let reason = t
                    .reason
                    .as_ref()
                    .map(wire)
                    .unwrap_or_else(|| "unknown".into());
                eprintln!("{}: failed: {reason}", t.id);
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
        self.active = Some(Active {
            prompt: p,
            field: 0,
            values: AnswerValues::default(),
            tag: None,
            sent: false,
        });
        if self.stale.is_none() {
            self.show(reader);
        }
    }

    /// Prints the active prompt and asks its first field.
    fn show(&mut self, reader: &mut Reader) {
        let Some(mut a) = self.active.take() else {
            return;
        };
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
        let a = self.active.as_mut().filter(|a| a.tag == Some(tag))?;
        a.tag = None;
        let line = match line {
            Ok(l) => l,
            Err(e) => {
                eprintln!("stdin: {e}; the prompt stays open for another Client");
                return None;
            }
        };
        let Some(f) = a.prompt.fields.get(a.field) else {
            // No fields (notice): Enter acknowledges.
            return Some((a.prompt.id.clone(), std::mem::take(&mut a.values)));
        };
        let mut value = if f.blob {
            match std::fs::read_to_string(line.as_str()) {
                Ok(s) => Zeroizing::new(s),
                Err(e) => {
                    eprintln!("{}: {e}", sanitize(&line));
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
        a.values
            .0
            .insert(f.name.clone(), std::mem::take(&mut *value));
        a.field += 1;
        if a.field < a.prompt.fields.len() {
            ask(a, reader);
            return None;
        }
        Some((a.prompt.id.clone(), std::mem::take(&mut a.values)))
    }

    fn on_answer(&mut self, r: Result<(), ClientError>, m: &Mirror, reader: &mut Reader) {
        let Some(a) = self.active.as_mut() else {
            return;
        };
        match r {
            Ok(()) => a.sent = true,
            Err(ClientError::Api(e)) if e.code == ErrorCode::AnswerInvalid => {
                eprintln!("Answer refused:");
                for err in &e.errors {
                    eprintln!("  {}", sanitize(err));
                }
                a.field = 0;
                a.values = AnswerValues::default();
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
            self.stale = a.tag;
            eprintln!();
            eprintln!("Prompt {why}; press Enter to continue.");
        } else {
            eprintln!("Prompt {why}.");
        }
    }
}

/// Asks for the active prompt's current field (or an Enter for a notice).
fn ask(a: &mut Active, reader: &mut Reader) {
    let Some(f) = a.prompt.fields.get(a.field) else {
        term::ask("Press Enter to dismiss");
        a.tag = Some(reader.request(false));
        return;
    };
    let label = sanitize(f.label.as_deref().unwrap_or(&f.name));
    if f.blob {
        term::ask(&format!("{label} (path to PEM file)"));
        a.tag = Some(reader.request(false));
    } else {
        term::ask(&label);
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
