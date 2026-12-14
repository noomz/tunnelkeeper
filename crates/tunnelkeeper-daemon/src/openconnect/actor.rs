//! openconnect adapter task (§C.engine T25). One task owns every
//! openconnect; the driver calls [`Openconnect`] while holding the Tunnels lock,
//! so those calls only enqueue. Per Engine session:
//!
//! 1. Client cert (Profile `client_cert`), then a password prompt (Forti
//!    SAML: a SAML prompt, no login).
//! 2. Login: `openconnect --authenticate` as nobody; stdin line 1 = password
//!    (SAML: cookie value), prompts by order (username, OTP, GP gateway).
//! 3. Tunnel: `--cookie-on-stdin`, `-U nobody`, push data from the
//!    `engine-hook` reports on the hook pipe.
//!
//! Transport failure keeps the tunnel process (in-process reconnect, tun +
//! cookie kept, B16); `start` on a held session = SIGUSR2. A new tunnel
//! process announces a fresh tun before its first Configured (B20).

use std::collections::BTreeMap;
use std::os::fd::OwnedFd;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use nix::sys::signal::Signal;
use tokio::io::{AsyncWriteExt, BufReader};
use tokio::process::ChildStdin;
use tokio::sync::{mpsc, oneshot};
use tunnelkeeper_api::wire::{AnswerValues, Engine, TunnelId};
use zeroize::Zeroizing;

use super::codec::{
    self, CAFILE, CERT_FD, Classifier, Flavor, HookEvent, KEY_FD, Login, Phase, PromptAction,
    Prompts, Target, TunnelOpts,
};
use crate::engine::{EngineEvent, FailureClass, Pushed, Report};
use crate::engine_hook;
use crate::launcher::{self, Exit, Handle, Line, Procs, Redact, RunAs, Spawn, Spawner, Stream};
use crate::openvpn::{is_pem, next_line};
use crate::tunnel::ConnectSpec;

/// Silence after a stderr chunk without newline that makes it a prompt.
pub const PROMPT_QUIET: Duration = Duration::from_millis(200);
/// stdout lines of one login kept for the COOKIE= parse.
const MAX_LOGIN_STDOUT: usize = 64;
/// GP gateway INFO entries kept.
const MAX_GATEWAYS: usize = 256;

#[derive(Debug, Clone)]
pub struct Config {
    /// User the login runs as: nobody (§C.engine T25).
    pub login_as: Option<RunAs>,
    /// Tests only: run the login as ourselves when `login_as` is None.
    pub same_user_login: bool,
    /// `-U` / `--csd-user` of the tunnel.
    pub user: String,
    /// Own executable: `engine-hook` script and HIP csd-wrapper.
    pub exe: PathBuf,
    pub cafile: PathBuf,
    /// `--reconnect-timeout`: ≥ the Daemon's reconnect budget.
    pub reconnect_timeout_s: u64,
    pub prompt_quiet: Duration,
}

impl Config {
    pub fn new() -> Self {
        Self {
            login_as: RunAs::nobody(),
            same_user_login: false,
            user: "nobody".into(),
            exe: std::env::current_exe().unwrap_or_default(),
            cafile: CAFILE.into(),
            reconnect_timeout_s: crate::backoff::BUDGET.as_secs(),
            prompt_quiet: PROMPT_QUIET,
        }
    }
}

impl Default for Config {
    fn default() -> Self {
        Self::new()
    }
}

enum Cmd {
    Start(TunnelId, Box<ConnectSpec>, String),
    Stop(TunnelId),
    Hold(TunnelId),
    Answer(TunnelId, AnswerValues),
    Drain(oneshot::Sender<()>),
}

/// Handle to the openconnect adapter task.
#[derive(Clone)]
pub struct Openconnect {
    tx: mpsc::UnboundedSender<Cmd>,
}

impl Openconnect {
    /// Starts the adapter task. It ends, stopping every openconnect, when
    /// every [`Openconnect`] handle is gone.
    pub fn spawn(
        spawner: Arc<dyn Spawner>,
        config: Config,
        reports: mpsc::UnboundedSender<Report>,
    ) -> Self {
        let (tx, rx) = mpsc::unbounded_channel();
        let (proc_tx, proc_rx) = mpsc::unbounded_channel();
        let actor = Actor {
            spawner,
            config,
            reports,
            rx,
            proc_tx,
            proc_rx,
            sessions: BTreeMap::new(),
            procs: Procs::default(),
            secrets: Arc::default(),
            generation: 0,
        };
        tokio::spawn(actor.run());
        Self { tx }
    }

    pub fn start(&self, id: &TunnelId, spec: &ConnectSpec, tun: &str) {
        let _ = self.tx.send(Cmd::Start(
            id.clone(),
            Box::new(spec.clone()),
            tun.to_owned(),
        ));
    }

    pub fn stop(&self, id: &TunnelId) {
        let _ = self.tx.send(Cmd::Stop(id.clone()));
    }

    /// Transport failure: keep the tunnel process (in-process reconnect);
    /// without one, stop.
    pub fn hold(&self, id: &TunnelId) {
        let _ = self.tx.send(Cmd::Hold(id.clone()));
    }

    pub fn answer(&self, id: &TunnelId, values: AnswerValues) {
        let _ = self.tx.send(Cmd::Answer(id.clone(), values));
    }

    /// Stops every openconnect (login and tunnel) process still running; resolves once none is left.
    /// `false`: the adapter task is gone, so what it ran is unknown.
    pub async fn drain(&self) -> bool {
        let (tx, rx) = oneshot::channel();
        self.tx.send(Cmd::Drain(tx)).is_ok() && rx.await.is_ok()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Step {
    /// Waiting for an answer before any process runs.
    Asking,
    /// Login process running.
    Login,
    /// Tunnel process running, no `connect` report yet.
    Connecting,
    Up,
    /// Transport failure reported; waiting for the driver's hold.
    Reconnecting,
    /// Held: openconnect retries on its own until the next start.
    Held,
    /// Started again while held (SIGUSR2): the next failed attempt reports.
    Retrying,
    /// Failure reported; waiting for the driver's stop.
    Failed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Need {
    Cert,
    Password,
    Otp,
    /// GP: at the gateway stage, not the portal.
    Saml {
        at_gateway: bool,
    },
}

struct LoginProc {
    generation: u64,
    handle: Handle,
    stdin: Option<ChildStdin>,
    prompts: Prompts,
    classifier: Classifier,
    stdout: Vec<String>,
    /// We stopped it (rejected form, SAML, failure): its exit says nothing.
    killed: bool,
}

struct TunnelProc {
    generation: u64,
    handle: Handle,
    classifier: Classifier,
    /// No Configured sent from this process yet: announce a fresh tun.
    fresh: bool,
}

struct Session {
    target: Target,
    realm: Option<String>,
    tun: String,
    step: Step,
    need: Option<Need>,
    /// PEM cert + key: written to fresh pipes for every spawn.
    cert: Option<(Zeroizing<String>, Zeroizing<String>)>,
    /// For the login's user prompt.
    username: Option<Zeroizing<String>>,
    login: Option<LoginProc>,
    tunnel: Option<TunnelProc>,
    /// What the last login printed (cookie, host, trust).
    session: Option<Login>,
    /// GP gateway list (label, name) from the login's INFO lines.
    gateways: Vec<(String, String)>,
    /// GP gateway name chosen (select answer or auto-pick).
    chosen: Option<String>,
    /// Last full stderr line: an OTP prompt's Gateway message.
    last_message: Option<String>,
    /// SAML rounds used: portal, gateway (≤ 1 each, B20).
    saml_rounds: [bool; 2],
    /// A `reconnect` report while held: sent at the next start.
    pending: Option<Pushed>,
}

enum ProcEvent {
    Line(Line),
    Hook(String),
    Exited(Exit),
}

struct FromProc {
    id: TunnelId,
    generation: u64,
    event: ProcEvent,
}

/// Reusable secret values per Tunnel, for the sync redactor. One-time
/// values (OTP, SAML cookie) never go here (V7).
type SecretSet = Arc<Mutex<BTreeMap<TunnelId, Vec<Zeroizing<String>>>>>;

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|p| p.into_inner())
}

fn redact(secrets: &SecretSet, id: &TunnelId, line: &str) -> String {
    let set = lock(secrets);
    let values: Vec<&str> = set
        .get(id)
        .into_iter()
        .flatten()
        .map(|v| v.as_str())
        .collect();
    codec::redact(line, &values).into_owned()
}

struct Actor {
    spawner: Arc<dyn Spawner>,
    config: Config,
    reports: mpsc::UnboundedSender<Report>,
    rx: mpsc::UnboundedReceiver<Cmd>,
    proc_tx: mpsc::UnboundedSender<FromProc>,
    proc_rx: mpsc::UnboundedReceiver<FromProc>,
    sessions: BTreeMap<TunnelId, Session>,
    procs: Procs,
    secrets: SecretSet,
    generation: u64,
}

/// Forwards a process's raw lines, then its exit (lines first: the exit
/// report comes after stdout/stderr EOF).
fn forward(
    id: TunnelId,
    generation: u64,
    mut lines: mpsc::UnboundedReceiver<Line>,
    handle: Handle,
    tx: mpsc::UnboundedSender<FromProc>,
) {
    tokio::spawn(async move {
        let send = |event| {
            let _ = tx.send(FromProc {
                id: id.clone(),
                generation,
                event,
            });
        };
        while let Some(l) = lines.recv().await {
            send(ProcEvent::Line(l));
        }
        send(ProcEvent::Exited(handle.exited().await));
    });
}

/// Pipes for `-c /dev/fd/4 -k /dev/fd/5`, written by their own task (a key
/// may outgrow the pipe buffer; openconnect reads once it runs). `owner`:
/// the user the Engine runs as. Linux re-opens `/dev/fd/N` through /proc,
/// checked against the pipe inode (root, 0600) → EACCES for nobody unless
/// the pipe is theirs (B18 class).
fn cert_pipes(
    spawn: &mut Spawn,
    cert: &str,
    key: &str,
    owner: Option<RunAs>,
) -> std::io::Result<()> {
    for (body, fd) in [(cert, CERT_FD), (key, KEY_FD)] {
        let (r, w) = std::io::pipe()?;
        #[cfg(target_os = "linux")]
        if let Some(u) = owner {
            std::os::unix::fs::fchown(&r, Some(u.uid), Some(u.gid))?;
        }
        #[cfg(not(target_os = "linux"))]
        let _ = owner;
        spawn.fds.push((OwnedFd::from(r), fd));
        let body = Zeroizing::new(body.to_owned());
        tokio::task::spawn_blocking(move || {
            let mut w = w;
            let _ = std::io::Write::write_all(&mut w, body.as_bytes());
        });
    }
    Ok(())
}

impl Actor {
    async fn run(mut self) {
        loop {
            tokio::select! {
                cmd = self.rx.recv() => match cmd {
                    Some(cmd) => self.command(cmd).await,
                    None => break,
                },
                Some(ev) = self.proc_rx.recv() => self.proc_event(ev).await,
            }
        }
        let ids: Vec<TunnelId> = self.sessions.keys().cloned().collect();
        for id in ids {
            self.teardown(&id);
        }
    }

    fn report(&self, id: &TunnelId, event: EngineEvent) {
        let _ = self.reports.send(Report::Tunnel {
            id: id.clone(),
            event,
        });
    }

    fn crashed(&mut self, id: &TunnelId) {
        if let Some(s) = self.sessions.get_mut(id) {
            s.step = Step::Failed;
            s.need = None;
        }
        let _ = self.reports.send(Report::Crashed {
            engine: Engine::Openconnect,
            tunnels: vec![id.clone()],
        });
    }

    /// Report the failure once; any login still running is stopped.
    fn fail(&mut self, id: &TunnelId, class: FailureClass) {
        let Some(s) = self.sessions.get_mut(id) else {
            return;
        };
        if let Some(l) = s.login.as_mut() {
            l.killed = true;
            l.handle.request_stop();
        }
        if s.step != Step::Failed {
            s.step = Step::Failed;
            s.need = None;
            self.report(id, EngineEvent::Failed(class));
        }
    }

    fn keep_secret(&self, id: &TunnelId, value: &str) {
        if value.is_empty() {
            return;
        }
        lock(&self.secrets)
            .entry(id.clone())
            .or_default()
            .push(Zeroizing::new(value.to_owned()));
    }

    fn redactor(&self, id: &TunnelId) -> Redact {
        let secrets = self.secrets.clone();
        let id = id.clone();
        Arc::new(move |line: &str| redact(&secrets, &id, line))
    }

    async fn command(&mut self, cmd: Cmd) {
        match cmd {
            Cmd::Start(id, spec, tun) => self.start(id, *spec, tun).await,
            Cmd::Stop(id) => self.teardown(&id),
            Cmd::Hold(id) => self.hold(&id),
            Cmd::Answer(id, values) => self.answer(&id, values).await,
            Cmd::Drain(tx) => {
                let done = self.procs.drain();
                tokio::spawn(async move {
                    done.await;
                    let _ = tx.send(());
                });
            }
        }
    }

    fn teardown(&mut self, id: &TunnelId) {
        let Some(s) = self.sessions.remove(id) else {
            return;
        };
        lock(&self.secrets).remove(id);
        if let Some(l) = s.login {
            l.handle.request_stop();
        }
        if let Some(t) = s.tunnel {
            t.handle.request_stop();
        }
    }

    fn hold(&mut self, id: &TunnelId) {
        match self.sessions.get_mut(id) {
            Some(s) if s.tunnel.is_some() => {
                s.step = Step::Held;
                s.need = None;
            }
            // No tunnel process to keep: hold = stop; start begins anew.
            Some(_) => self.teardown(id),
            None => {}
        }
    }

    async fn start(&mut self, id: TunnelId, spec: ConnectSpec, tun: String) {
        if let Some(s) = self.sessions.get_mut(&id)
            && let Some(t) = &s.tunnel
            && matches!(s.step, Step::Held | Step::Reconnecting | Step::Retrying)
        {
            if let Some(pushed) = s.pending.take() {
                // openconnect reconnected on its own meanwhile.
                s.step = Step::Up;
                self.report(&id, EngineEvent::Configured(pushed));
            } else {
                // Retry now: SIGUSR2 ends openconnect's reconnect sleep.
                s.step = Step::Retrying;
                t.handle.signal(Signal::SIGUSR2);
            }
            return;
        }
        self.teardown(&id);
        let (target, realm) = match (&spec.globalprotect, &spec.forti_ssl) {
            (Some(gp), _) => (Target::globalprotect(gp), None),
            (None, Some(f)) => (Target::forti_ssl(f), f.realm.clone()),
            (None, None) => {
                tracing::warn!(tunnel = %id.0, "openconnect Tunnel without [globalprotect] or [forti_ssl]");
                self.report(&id, EngineEvent::Failed(FailureClass::Unclassified));
                return;
            }
        };
        let client_cert = target.client_cert;
        self.sessions.insert(
            id.clone(),
            Session {
                target,
                realm,
                tun,
                step: Step::Asking,
                need: None,
                cert: None,
                username: None,
                login: None,
                tunnel: None,
                session: None,
                gateways: Vec::new(),
                chosen: None,
                last_message: None,
                saml_rounds: [false; 2],
                pending: None,
            },
        );
        if client_cert {
            self.ask(&id, Need::Cert);
        } else {
            self.ask_credentials(&id);
        }
    }

    fn ask(&mut self, id: &TunnelId, need: Need) {
        let s = self.sessions.get_mut(id).expect("session");
        s.need = Some(need);
        let req = match need {
            Need::Cert => codec::certificate_prompt(),
            Need::Password => codec::password_prompt(),
            Need::Otp => codec::otp_prompt(s.last_message.as_deref()),
            Need::Saml { .. } => unreachable!("SAML prompts carry a URL"),
        };
        self.report(id, EngineEvent::Prompt(req));
    }

    fn ask_saml(&mut self, id: &TunnelId, at_gateway: bool, url: String) {
        let s = self.sessions.get_mut(id).expect("session");
        s.need = Some(Need::Saml { at_gateway });
        // Gateway stage: the cookie is the chosen gateway's (B20).
        let server = match (&s.chosen, at_gateway) {
            (Some(name), true) => s.target.gateway_stage(name).origin(),
            _ => s.target.origin(),
        };
        let req = codec::saml_prompt(s.target.flavor, url, server, at_gateway);
        self.report(id, EngineEvent::Prompt(req));
    }

    fn ask_credentials(&mut self, id: &TunnelId) {
        let s = self.sessions.get_mut(id).expect("session");
        if s.target.flavor == Flavor::Forti && s.target.saml {
            let url = s.target.forti_saml_url(s.realm.as_deref());
            s.saml_rounds[0] = true;
            self.ask_saml(id, false, url);
        } else {
            self.ask(id, Need::Password);
        }
    }

    async fn answer(&mut self, id: &TunnelId, mut values: AnswerValues) {
        let Some(need) = self.sessions.get_mut(id).and_then(|s| s.need.take()) else {
            tracing::debug!(tunnel = %id.0, "answer with no openconnect prompt open");
            return;
        };
        let mut take = |k: &str| {
            values
                .0
                .get_mut(k)
                .map(|v| Zeroizing::new(std::mem::take(v)))
        };
        match need {
            Need::Cert => {
                let (Some(cert), Some(key)) = (take("cert"), take("key")) else {
                    return self.fail(id, FailureClass::Unclassified);
                };
                if !is_pem(&cert) || !is_pem(&key) {
                    tracing::warn!(tunnel = %id.0, "certificate answer is not PEM");
                    return self.fail(id, FailureClass::Unclassified);
                }
                for v in [&cert, &key] {
                    for l in v
                        .lines()
                        .filter(|l| l.len() >= 16 && !l.starts_with("-----"))
                    {
                        self.keep_secret(id, l);
                    }
                }
                self.sessions.get_mut(id).expect("session").cert = Some((cert, key));
                self.ask_credentials(id);
            }
            Need::Password => {
                let (Some(user), Some(password)) = (take("username"), take("password")) else {
                    return self.fail(id, FailureClass::Unclassified);
                };
                // V37: CR/LF/NUL would spill into the next prompt's line.
                let (Some(_), Some(line)) =
                    (codec::stdin_line(&user), codec::stdin_line(&password))
                else {
                    tracing::warn!(tunnel = %id.0, "credential holds a line break; openconnect cannot take it");
                    return self.fail(id, FailureClass::Unclassified);
                };
                self.keep_secret(id, &user);
                self.keep_secret(id, &password);
                self.sessions.get_mut(id).expect("session").username = Some(user);
                self.spawn_login(id, None, line).await;
            }
            Need::Otp => {
                let Some(line) = take("otp").and_then(|o| codec::stdin_line(&o)) else {
                    tracing::warn!(tunnel = %id.0, "OTP answer missing or holds a line break");
                    return self.fail(id, FailureClass::Unclassified);
                };
                // One-time: written, then dropped (V7).
                if !self.write_login(id, &line).await {
                    self.fail(id, FailureClass::Unclassified);
                }
            }
            Need::Saml { at_gateway } => {
                self.saml_answer(id, at_gateway, take("username"), take("cookie"))
                    .await
            }
        }
    }

    async fn saml_answer(
        &mut self,
        id: &TunnelId,
        at_gateway: bool,
        username: Option<Zeroizing<String>>,
        cookie: Option<Zeroizing<String>>,
    ) {
        let flavor = self.sessions[id].target.flavor;
        let Some((usergroup, value)) = cookie
            .as_deref()
            .and_then(|c| codec::saml_cookie(flavor, c, at_gateway))
        else {
            tracing::warn!(tunnel = %id.0, "SAML answer is not a cookie this Gateway takes");
            return self.fail(id, FailureClass::Unclassified);
        };
        match flavor {
            Flavor::Forti => {
                let s = &self.sessions[id];
                match Login::forti_saml(&s.target, &value, &self.config.cafile) {
                    Ok(login) => {
                        self.sessions.get_mut(id).expect("session").session = Some(login);
                        self.spawn_tunnel(id).await;
                    }
                    Err(_) => self.fail(id, FailureClass::Unclassified),
                }
            }
            Flavor::Gp => {
                let user = username.unwrap_or_default();
                let (Some(_), Some(line)) = (codec::stdin_line(&user), codec::stdin_line(&value))
                else {
                    return self.fail(id, FailureClass::Unclassified);
                };
                self.keep_secret(id, &user);
                self.sessions.get_mut(id).expect("session").username = Some(user);
                self.spawn_login(id, usergroup, line).await;
            }
        }
    }

    /// Spawn the login, stdin line 1 = `first` (password or SAML cookie value).
    async fn spawn_login(
        &mut self,
        id: &TunnelId,
        usergroup: Option<String>,
        first: Zeroizing<String>,
    ) {
        if self.config.login_as.is_none() && !self.config.same_user_login {
            tracing::warn!(tunnel = %id.0, "no user nobody: openconnect login refused (it parses Gateway input)");
            return self.fail(id, FailureClass::Unclassified);
        }
        // Login stdout is parsed, never logged (§C.engine T25).
        let inner = self.redactor(id);
        let redact: Redact = Arc::new(move |line: &str| match login_output_key(line) {
            Some(key) => format!("{key}=<redacted>"),
            None => inner(line),
        });
        let s = self.sessions.get_mut(id).expect("session");
        // GP gateway-stage SAML: log in at the chosen gateway (B20).
        let target = match (&usergroup, &s.chosen) {
            (Some(ug), Some(name)) if ug.starts_with("gateway:") => s.target.gateway_stage(name),
            _ => s.target.clone(),
        };
        let args = codec::login_args(&target, &self.config.cafile, usergroup.as_deref());
        let mut spawn = Spawn::new(args, redact);
        spawn.stdin = true;
        spawn.user = self.config.login_as;
        spawn.prompt_quiet = Some(self.config.prompt_quiet);
        let (ltx, lrx) = mpsc::unbounded_channel();
        spawn.lines = Some(ltx);
        if let Some((cert, key)) = &s.cert
            && let Err(e) = cert_pipes(&mut spawn, cert, key, self.config.login_as)
        {
            tracing::warn!(tunnel = %id.0, error = %e, "openconnect cert pipes");
            return self.fail(id, FailureClass::Unclassified);
        }
        let running = match self.spawner.spawn(Engine::Openconnect, spawn) {
            Ok(r) => r,
            Err(e) => {
                tracing::warn!(tunnel = %id.0, error = %e, "openconnect login start failed");
                return self.fail(id, FailureClass::Unclassified);
            }
        };
        self.procs.track(&running.handle);
        let generation = self.generation;
        self.generation += 1;
        forward(
            id.clone(),
            generation,
            lrx,
            running.handle.clone(),
            self.proc_tx.clone(),
        );
        let s = self.sessions.get_mut(id).expect("session");
        s.step = Step::Login;
        s.gateways.clear();
        s.last_message = None;
        s.login = Some(LoginProc {
            generation,
            handle: running.handle,
            stdin: running.stdin,
            prompts: Prompts::new(target.flavor),
            classifier: Classifier::default(),
            stdout: Vec::new(),
            killed: false,
        });
        if !self.write_login(id, &first).await {
            self.fail(id, FailureClass::Unclassified);
        }
    }

    async fn write_login(&mut self, id: &TunnelId, line: &str) -> bool {
        let Some(stdin) = self
            .sessions
            .get_mut(id)
            .and_then(|s| s.login.as_mut())
            .and_then(|l| l.stdin.as_mut())
        else {
            return false;
        };
        stdin.write_all(line.as_bytes()).await.is_ok() && stdin.flush().await.is_ok()
    }

    async fn spawn_tunnel(&mut self, id: &TunnelId) {
        let redact = self.redactor(id);
        let s = self.sessions.get_mut(id).expect("session");
        let Some(login) = &s.session else {
            return self.fail(id, FailureClass::Unclassified);
        };
        let opts = TunnelOpts {
            tun: &s.tun,
            user: &self.config.user,
            exe: &self.config.exe,
            reconnect_timeout_s: self.config.reconnect_timeout_s,
        };
        let args = match codec::tunnel_args(&s.target, login, &opts) {
            Ok(a) => a,
            Err(e) => {
                tracing::warn!(tunnel = %id.0, error = ?e, "openconnect tunnel argv");
                return self.fail(id, FailureClass::Unclassified);
            }
        };
        let cookie = std::str::from_utf8(login.cookie.expose())
            .ok()
            .and_then(codec::stdin_line);
        let Some(cookie) = cookie else {
            return self.fail(id, FailureClass::Unclassified);
        };
        let mut spawn = Spawn::new(args, redact);
        spawn.stdin = true;
        let (ltx, lrx) = mpsc::unbounded_channel();
        spawn.lines = Some(ltx);
        let hook = match launcher::hook_pipe(&mut spawn) {
            Ok(h) => h,
            Err(e) => {
                tracing::warn!(tunnel = %id.0, error = %e, "openconnect hook pipe");
                return self.fail(id, FailureClass::Unclassified);
            }
        };
        // Tunnel reads them as root, before `-U` (0002 keeps them in memory).
        if let Some((cert, key)) = &s.cert
            && let Err(e) = cert_pipes(&mut spawn, cert, key, None)
        {
            tracing::warn!(tunnel = %id.0, error = %e, "openconnect cert pipes");
            return self.fail(id, FailureClass::Unclassified);
        }
        let mut running = match self.spawner.spawn(Engine::Openconnect, spawn) {
            Ok(r) => r,
            Err(e) => {
                tracing::warn!(tunnel = %id.0, error = %e, "openconnect tunnel start failed");
                return self.fail(id, FailureClass::Unclassified);
            }
        };
        self.procs.track(&running.handle);
        let generation = self.generation;
        self.generation += 1;
        // Cookie on stdin, then EOF.
        if let Some(mut stdin) = running.stdin.take() {
            let ok = stdin.write_all(cookie.as_bytes()).await.is_ok();
            drop(stdin);
            if !ok {
                running.handle.request_stop();
                return self.fail(id, FailureClass::Unclassified);
            }
        }
        forward(
            id.clone(),
            generation,
            lrx,
            running.handle.clone(),
            self.proc_tx.clone(),
        );
        let tx = self.proc_tx.clone();
        let hid = id.clone();
        tokio::spawn(async move {
            let mut reader = BufReader::new(hook);
            let mut buf = Vec::new();
            while let Some(line) = next_line(&mut reader, &mut buf).await {
                let _ = tx.send(FromProc {
                    id: hid.clone(),
                    generation,
                    event: ProcEvent::Hook(line),
                });
            }
        });
        let s = self.sessions.get_mut(id).expect("session");
        s.step = Step::Connecting;
        s.tunnel = Some(TunnelProc {
            generation,
            handle: running.handle,
            classifier: Classifier::default(),
            fresh: true,
        });
    }

    async fn proc_event(&mut self, ev: FromProc) {
        let id = ev.id;
        let Some(s) = self.sessions.get(&id) else {
            return;
        };
        let phase = if s
            .login
            .as_ref()
            .is_some_and(|l| l.generation == ev.generation)
        {
            Phase::Login
        } else if s
            .tunnel
            .as_ref()
            .is_some_and(|t| t.generation == ev.generation)
        {
            Phase::Tunnel
        } else {
            return;
        };
        match (phase, ev.event) {
            (Phase::Login, ProcEvent::Line(l)) => self.login_line(&id, l).await,
            (Phase::Login, ProcEvent::Exited(e)) => self.login_exit(&id, e).await,
            (Phase::Tunnel, ProcEvent::Line(l)) => self.tunnel_line(&id, &l.text),
            (Phase::Tunnel, ProcEvent::Hook(h)) => self.hook(&id, &h),
            (Phase::Tunnel, ProcEvent::Exited(e)) => self.tunnel_exit(&id, e),
            (Phase::Login, ProcEvent::Hook(_)) => {}
        }
    }

    async fn login_line(&mut self, id: &TunnelId, line: Line) {
        let s = self.sessions.get_mut(id).expect("session");
        if s.step == Step::Failed {
            return;
        }
        let login = s.login.as_mut().expect("login phase");
        login.classifier.line(&line.text);
        if line.stream == Stream::Stdout {
            if login.stdout.len() < MAX_LOGIN_STDOUT {
                login.stdout.push(line.text);
            }
            return;
        }
        if line.partial {
            return self.login_prompt(id, &line.text).await;
        }
        let text = line.text;
        if let Some(entry) = codec::gateway_entry(&text) {
            if s.gateways.len() < MAX_GATEWAYS {
                s.gateways.push(entry);
            }
        } else if codec::is_gateway_select(&text) {
            // One gateway: openconnect picks it (`GATEWAY: [l]:l`); the pin still holds.
            let label = text
                .rsplit_once("]:")
                .map(|(_, l)| l.to_owned())
                .unwrap_or_default();
            let prompt = format!("GATEWAY: [{label}]:");
            let ok = codec::choose_gateway(&s.gateways, s.target.gateway.as_deref(), &prompt)
                .is_some_and(|l| l == label);
            if !ok {
                tracing::warn!(tunnel = %id.0, "GP gateway auto-picked is not the Profile's");
                return self.fail(id, FailureClass::Unclassified);
            }
            s.chosen = name_of(&s.gateways, &label);
        } else if let Some(url) = codec::saml_required(&text) {
            let at_gateway = s.chosen.is_some();
            let round = usize::from(at_gateway);
            if s.saml_rounds[round] {
                tracing::warn!(tunnel = %id.0, "Gateway asks for SAML again");
                return self.fail(id, FailureClass::Unclassified);
            }
            s.saml_rounds[round] = true;
            login.killed = true;
            login.handle.request_stop();
            let url = url.to_owned();
            self.ask_saml(id, at_gateway, url);
        } else if !text.trim().is_empty() {
            s.last_message = Some(text);
        }
    }

    async fn login_prompt(&mut self, id: &TunnelId, label: &str) {
        let s = self.sessions.get_mut(id).expect("session");
        let message = s.last_message.as_deref();
        let action = s
            .login
            .as_mut()
            .expect("login phase")
            .prompts
            .next(label, message);
        match action {
            PromptAction::Username => {
                let user = s.username.take().unwrap_or_default();
                let Some(line) = codec::stdin_line(&user) else {
                    return self.fail(id, FailureClass::Unclassified);
                };
                if !self.write_login(id, &line).await {
                    self.fail(id, FailureClass::Unclassified);
                }
            }
            PromptAction::Otp => self.ask(id, Need::Otp),
            PromptAction::Gateway => {
                let Some(label) =
                    codec::choose_gateway(&s.gateways, s.target.gateway.as_deref(), label)
                else {
                    tracing::warn!(tunnel = %id.0, "GP gateway pin not offered (or label shared)");
                    return self.fail(id, FailureClass::Unclassified);
                };
                s.chosen = name_of(&s.gateways, &label);
                let line = codec::stdin_line(&label).expect("label has no control chars");
                if !self.write_login(id, &line).await {
                    self.fail(id, FailureClass::Unclassified);
                }
            }
            PromptAction::Rejected => {
                s.login.as_mut().expect("login phase").classifier.rejected();
                self.fail(id, FailureClass::Auth);
            }
            PromptAction::Unclassified => self.fail(id, FailureClass::Unclassified),
        }
    }

    async fn login_exit(&mut self, id: &TunnelId, exit: Exit) {
        let s = self.sessions.get_mut(id).expect("session");
        let login = s.login.take().expect("login phase");
        if login.killed || exit.requested || s.step == Step::Failed {
            return;
        }
        if exit.code == Some(0) {
            match codec::parse_login(login.stdout.iter().map(String::as_str)) {
                Ok(l) => {
                    if let Ok(cookie) = std::str::from_utf8(l.cookie.expose()) {
                        self.keep_secret(id, cookie);
                    }
                    let s = self.sessions.get_mut(id).expect("session");
                    s.session = Some(l);
                    self.spawn_tunnel(id).await;
                }
                Err(key) => {
                    tracing::warn!(tunnel = %id.0, key, "openconnect login output not understood");
                    self.fail(id, FailureClass::Unclassified);
                }
            }
            return;
        }
        match login.classifier.exit(Phase::Login, exit.code) {
            Some(class) => self.fail(id, class),
            None => {
                tracing::warn!(tunnel = %id.0, code = ?exit.code, signal = ?exit.signal, "openconnect login exited");
                self.crashed(id);
            }
        }
    }

    fn tunnel_line(&mut self, id: &TunnelId, text: &str) {
        let s = self.sessions.get_mut(id).expect("session");
        s.tunnel
            .as_mut()
            .expect("tunnel phase")
            .classifier
            .line(text);
        if s.step == Step::Retrying && codec::reconnect_attempt_failed(text) {
            // The retry the driver asked for failed; openconnect sleeps on.
            s.step = Step::Reconnecting;
            self.report(id, EngineEvent::Failed(FailureClass::Transport));
        }
    }

    fn hook(&mut self, id: &TunnelId, frame: &str) {
        let s = self.sessions.get_mut(id).expect("session");
        let event = engine_hook::decode(frame).and_then(|r| {
            let login = s.session.as_ref().ok_or("no login")?;
            codec::hook_event(&r, &s.tun, login)
        });
        match event {
            Err(e) => {
                tracing::warn!(tunnel = %id.0, error = %e, "openconnect hook report refused");
                self.fail(id, FailureClass::Unclassified);
            }
            Ok(HookEvent::Ignore) => {}
            Ok(HookEvent::Reconnecting) => {
                if s.step == Step::Up {
                    tracing::info!(tunnel = %id.0, "openconnect reconnecting");
                    s.step = Step::Reconnecting;
                    self.report(id, EngineEvent::Failed(FailureClass::Transport));
                }
            }
            Ok(HookEvent::Configured { pushed, excluded }) => {
                if excluded > 0 {
                    tracing::warn!(tunnel = %id.0, excluded, "pushed split-exclude routes dropped (no exclusion slot)");
                }
                match s.step {
                    Step::Held | Step::Reconnecting => s.pending = Some(pushed),
                    Step::Connecting | Step::Up | Step::Retrying => {
                        let t = s.tunnel.as_mut().expect("tunnel phase");
                        let fresh = std::mem::take(&mut t.fresh);
                        s.step = Step::Up;
                        if fresh {
                            self.report(id, EngineEvent::TunReset);
                        }
                        self.report(id, EngineEvent::Configured(pushed));
                    }
                    _ => {}
                }
            }
        }
    }

    fn tunnel_exit(&mut self, id: &TunnelId, exit: Exit) {
        let s = self.sessions.get_mut(id).expect("session");
        let tunnel = s.tunnel.take().expect("tunnel phase");
        // Cookie gone with it: the next start logs in again.
        s.session = None;
        s.pending = None;
        if exit.requested || s.step == Step::Failed {
            return;
        }
        match tunnel.classifier.exit(Phase::Tunnel, exit.code) {
            Some(FailureClass::Transport) => {
                tracing::info!(tunnel = %id.0, code = ?exit.code, "openconnect session ended");
                match s.step {
                    // Already reported; the next start respawns.
                    Step::Held | Step::Reconnecting => {}
                    _ => {
                        s.step = Step::Reconnecting;
                        self.report(id, EngineEvent::Failed(FailureClass::Transport));
                    }
                }
            }
            Some(class) => self.fail(id, class),
            None => {
                tracing::warn!(tunnel = %id.0, code = ?exit.code, signal = ?exit.signal, "openconnect exited");
                self.crashed(id);
            }
        }
    }
}

/// `KEY` of a `--authenticate` output line (`COOKIE= HOST= CONNECT_URL=
/// FINGERPRINT= RESOLVE=`).
fn login_output_key(line: &str) -> Option<&str> {
    let (key, _) = line.trim_start().split_once('=')?;
    ["COOKIE", "HOST", "CONNECT_URL", "FINGERPRINT", "RESOLVE"]
        .into_iter()
        .find(|k| *k == key)
}

fn name_of(entries: &[(String, String)], label: &str) -> Option<String> {
    entries
        .iter()
        .find(|(l, _)| l == label)
        .map(|(_, n)| n.clone())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::launcher::Verified;

    /// L1 (root, Linux): the nobody login opens its cert pipes by path
    /// (`/dev/fd/4`), as openconnect does. Skipped unless root.
    #[tokio::test]
    async fn login_cert_pipes_readable_as_nobody() {
        if !nix::unistd::geteuid().is_root() {
            return;
        }
        let nobody = RunAs::nobody().expect("user nobody");
        let mut spawn = Spawn::new(
            vec!["-c".into(), "cat /dev/fd/4 /dev/fd/5".into()],
            Arc::new(|l: &str| l.to_owned()),
        );
        spawn.user = Some(nobody);
        let (tx, mut rx) = mpsc::unbounded_channel();
        spawn.lines = Some(tx);
        cert_pipes(&mut spawn, "CERT\n", "KEY\n", Some(nobody)).unwrap();
        let running = Verified::unchecked(Engine::Openconnect, "/bin/sh")
            .spawn(spawn)
            .unwrap();
        let exit = running.handle.exited().await;
        let mut out = Vec::new();
        while let Ok(l) = rx.try_recv() {
            out.push(l.text);
        }
        assert_eq!(exit.code, Some(0), "{out:?}");
        assert_eq!(out, ["CERT", "KEY"]);
    }
}
