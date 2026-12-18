//! charon adapter (§C.engine, §C.arch T23): one strongSwan charon serves
//! every IPsec Tunnel. One task owns it and its VICI connection; the driver
//! calls [`Charon`] while holding the Tunnels lock, so those calls only
//! enqueue. Results go back as [`Report`]s.
//!
//! - Lazy start on the first IPsec Tunnel, stop after the last; each start
//!   writes a root-only `strongswan.conf` (V2: charon installs no route, VIP
//!   or DNS; V5: no secret in it).
//! - Per Tunnel: PSK prompt, then XAuth (v1) / EAP (v2) username + password,
//!   then `load-shared`, `load-conn` (proposals verbatim, V16), `initiate` on
//!   its own VICI connection: charon raises no alert for every failure (a
//!   rejected XAuth password raises none), so the result of the initiate,
//!   classified by the alerts and log lines before it, ends a failed attempt.
//! - Child up → `Configured` with VIPs, routes and selectors from the
//!   traffic selectors (V20 is checked by the driver), DNS from the patched
//!   vici keys. Alerts and down events classify failures.
//! - charon exiting on its own fails every Tunnel on it with one report (V34).

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsString;
use std::io::Write;
use std::net::IpAddr;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use ipnet::{IpNet, Ipv4Subnets, Ipv6Subnets};
use tokio::sync::{mpsc, oneshot};
use tokio::task::AbortHandle;
use tunnelkeeper_api::wire::{AnswerValues, Engine, PromptField, PromptKind, TunnelId};
use tunnelkeeper_profile::{Ike, IkeMode, Ipsec};
use zeroize::Zeroizing;

use crate::engine::{EngineEvent, FailureClass, PromptRequest, Pushed, Report};
use crate::launcher::{Exit, Handle, Procs, Redact, Spawn, Spawner};
use crate::tunnel::ConnectSpec;
use crate::vici::{Client, Events, Message};

/// Default DPD interval when the Profile sets none.
pub const DPD_DEFAULT_S: u32 = 30;
/// How long charon gets to open its VICI socket.
pub const VICI_WAIT: Duration = Duration::from_secs(5);

#[derive(Debug, Clone)]
pub struct Config {
    /// Root-only runtime dir: `strongswan.conf`, `charon.vici`, `charon.pid`.
    pub runtime_dir: PathBuf,
    pub vici_wait: Duration,
    /// Kernel interface plugins of this OS's build.
    pub kernel_plugins: &'static str,
}

impl Config {
    pub fn new(runtime_dir: &Path) -> Self {
        Self {
            runtime_dir: runtime_dir.to_owned(),
            vici_wait: VICI_WAIT,
            kernel_plugins: if cfg!(target_os = "linux") {
                "kernel-netlink"
            } else {
                "kernel-pfkey kernel-pfroute"
            },
        }
    }

    pub fn conf_path(&self) -> PathBuf {
        self.runtime_dir.join("strongswan.conf")
    }

    pub fn vici_path(&self) -> PathBuf {
        self.runtime_dir.join("charon.vici")
    }
}

/// The `strongswan.conf` written before each start. Nothing secret (V5);
/// charon applies no route, VIP or DNS (V2); log levels ≤ 1 (level 4 would
/// print secrets).
pub fn strongswan_conf(config: &Config) -> String {
    format!(
        "# Written by tunnelkeeper before each charon start. No secrets here.\n\
         charon {{\n\
         \x20   load_modular = no\n\
         \x20   load = openssl nonce random vici socket-default xauth-generic unity eap-identity eap-mschapv2 {kernel}\n\
         \x20   install_routes = no\n\
         \x20   install_virtual_ip = no\n\
         \x20   routing_table = 0\n\
         \x20   make_before_break = yes\n\
         \x20   filelog {{\n\
         \x20       stderr {{\n\
         \x20           default = 1\n\
         \x20       }}\n\
         \x20   }}\n\
         \x20   plugins {{\n\
         \x20       vici {{\n\
         \x20           socket = unix://{vici}\n\
         \x20       }}\n\
         \x20   }}\n\
         }}\n",
        kernel = config.kernel_plugins,
        vici = config.vici_path().display(),
    )
}

/// VICI connection name of a Tunnel.
pub fn conn_name(id: &TunnelId) -> String {
    format!("tunnelkeeper-{}", id.0.replace('.', "-"))
}

/// Who a loaded secret belongs to (§C.secret T23): PSK → `remote_id` (none =
/// any); XAuth/EAP → username + `remote_id`. The credential manager ranks a
/// remote match first, so Tunnels with distinct `remote_id` never swap.
pub fn owners(ipsec: &Ipsec, username: Option<&str>) -> Vec<String> {
    username
        .map(str::to_owned)
        .into_iter()
        .chain(ipsec.remote_id.clone())
        .collect()
}

/// `load-conn` for one Tunnel. Proposals exactly as the Profile lists them,
/// nothing appended (V16).
pub fn load_conn(conn: &str, ipsec: &Ipsec, username: &str) -> Message {
    let mut peer = Message::new();
    let (version, aggressive) = match ipsec.ike {
        Ike::V1(mode) => ("1", Some(mode == IkeMode::Aggressive)),
        Ike::V2 => ("2", None),
    };
    peer = peer.kv("version", version);
    if let Some(aggressive) = aggressive {
        peer = peer.kv("aggressive", if aggressive { "yes" } else { "no" });
    }
    peer = peer
        .list("remote_addrs", [&ipsec.gateway])
        .list("proposals", &ipsec.ike_proposals)
        .list("vips", ["0.0.0.0"])
        .kv("keyingtries", "1")
        .kv("unique", "no")
        .kv("mobike", "no")
        .kv("fragmentation", ipsec.fragmentation_or_default().as_str())
        .kv(
            "dpd_delay",
            format!("{}s", ipsec.dpd_s.unwrap_or(DPD_DEFAULT_S)),
        );
    if let Some(s) = ipsec.ike_lifetime_s {
        peer = peer.kv("rekey_time", format!("{s}s"));
    }
    let with_id = |m: Message, id: &Option<String>| match id {
        Some(id) => m.kv("id", id),
        None => m,
    };
    match ipsec.ike {
        Ike::V1(_) => {
            peer = peer
                .section(
                    "local-1",
                    with_id(Message::new().kv("auth", "psk"), &ipsec.local_id),
                )
                .section(
                    "local-2",
                    Message::new().kv("auth", "xauth").kv("xauth_id", username),
                );
        }
        Ike::V2 => {
            let local = Message::new().kv("auth", "eap").kv("eap_id", username);
            peer = peer.section("local-1", with_id(local, &ipsec.local_id));
        }
    }
    peer = peer.section(
        "remote-1",
        with_id(Message::new().kv("auth", "psk"), &ipsec.remote_id),
    );
    let mut child = Message::new()
        .list("esp_proposals", &ipsec.esp_proposals)
        .list("local_ts", ["dynamic"])
        .list("remote_ts", ["0.0.0.0/0"])
        .kv("dpd_action", "clear")
        .kv("start_action", "none")
        .kv("close_action", "none");
    if let Some(s) = ipsec.esp_lifetime_s {
        child = child.kv("rekey_time", format!("{s}s"));
    }
    peer = peer.section("children", Message::new().section(conn, child));
    Message::new().section(conn, peer)
}

/// What an `alert` means for the Tunnel it names; None = informational.
pub fn classify_alert(alert: &str) -> Option<FailureClass> {
    Some(match alert {
        "local-auth-failed" | "peer-auth-failed" | "authorization-failed" => FailureClass::Auth,
        "peer-init-unreachable"
        | "retransmit-send-timeout"
        | "half-open-timeout"
        | "peer-addr-failed"
        | "ike-sa-expired" => FailureClass::Transport,
        "proposal-mismatch-ike"
        | "proposal-mismatch-child"
        | "ts-mismatch"
        | "vip-failure"
        | "install-child-sa-failed"
        | "install-child-policy-failed" => FailureClass::Unclassified,
        a if a.starts_with("cert-") => FailureClass::Unclassified,
        _ => return None,
    })
}

/// A traffic selector as nets. Ranges become covering prefixes; a selector
/// narrowed to a protocol or port covers nothing (V20 stays strict).
pub fn selector_nets(ts: &str) -> Vec<IpNet> {
    if ts.contains('[') {
        return Vec::new();
    }
    if let Some((a, b)) = ts.split_once("..") {
        return match (a.parse::<IpAddr>(), b.parse::<IpAddr>()) {
            (Ok(IpAddr::V4(a)), Ok(IpAddr::V4(b))) => {
                Ipv4Subnets::new(a, b, 0).map(IpNet::V4).collect()
            }
            (Ok(IpAddr::V6(a)), Ok(IpAddr::V6(b))) => {
                Ipv6Subnets::new(a, b, 0).map(IpNet::V6).collect()
            }
            _ => Vec::new(),
        };
    }
    host_net(ts).into_iter().collect()
}

/// `a.b.c.d` or `a.b.c.d/n` (and IPv6) as a net.
fn host_net(s: &str) -> Option<IpNet> {
    s.parse::<IpNet>()
        .ok()
        .or_else(|| s.parse::<IpAddr>().ok().map(IpNet::from))
}

/// Split-DNS domains from `dns-domains` items: UNITY_SPLITDNS_NAME packs
/// several, comma or space separated. Anything not a plain DNS name is
/// dropped.
pub fn dns_domains<'a>(items: impl IntoIterator<Item = &'a str>) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for item in items {
        for d in item.split([',', ' ']) {
            let d = d.trim().trim_end_matches('.').to_ascii_lowercase();
            let ok = !d.is_empty()
                && d.len() <= 253
                && d.chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '.')
                && !d.starts_with('.')
                && !d.contains("..");
            if ok && !out.contains(&d) {
                out.push(d);
            }
        }
    }
    out
}

/// `Configured` from a `child-updown` IKE_SA section (VIPs required).
pub fn pushed(ipsec: &Ipsec, ike: &Message) -> Option<Pushed> {
    let addresses: Vec<IpNet> = ike
        .strs("local-vips")
        .into_iter()
        .filter_map(|v| v.parse::<IpAddr>().ok().map(IpNet::from))
        .collect();
    if addresses.is_empty() {
        return None;
    }
    let mut selectors: Vec<IpNet> = Vec::new();
    if let Some(children) = ike.sub("child-sas") {
        for (_, child) in children.sections() {
            for ts in child.strs("remote-ts") {
                selectors.extend(selector_nets(ts));
            }
        }
    }
    let routes = selectors.clone();
    Some(Pushed {
        gateway: Some(ipsec.gateway.clone()),
        gateway_addr: ike.str("remote-host").and_then(|h| h.parse().ok()),
        addresses,
        routes,
        dns_servers: ike
            .strs("dns")
            .into_iter()
            .filter_map(|s| s.parse().ok())
            .collect(),
        dns_domains: dns_domains(ike.strs("dns-domains")),
        selectors: Some(selectors),
    })
}

fn field(name: &str, secret: bool) -> PromptField {
    PromptField {
        name: name.into(),
        label: None,
        secret,
        one_time: false,
        blob: false,
    }
}

fn psk_prompt() -> PromptRequest {
    PromptRequest {
        kind: PromptKind::Psk,
        fields: vec![field("psk", true)],
        login_url: None,
        saml_server: None,
        gp_stage: None,
    }
}

fn creds_prompt(ike: Ike) -> PromptRequest {
    PromptRequest {
        kind: match ike {
            Ike::V1(_) => PromptKind::Xauth,
            Ike::V2 => PromptKind::Password,
        },
        fields: vec![field("username", false), field("password", true)],
        login_url: None,
        saml_server: None,
        gp_stage: None,
    }
}

enum Cmd {
    Start(TunnelId, Box<ConnectSpec>),
    Stop(TunnelId),
    Answer(TunnelId, AnswerValues),
    Drain(oneshot::Sender<()>),
}

/// Handle to the charon adapter task.
#[derive(Clone)]
pub struct Charon {
    tx: mpsc::UnboundedSender<Cmd>,
}

impl Charon {
    /// Starts the adapter task. It ends when every [`Charon`] handle is gone.
    pub fn spawn(
        spawner: Arc<dyn Spawner>,
        config: Config,
        reports: mpsc::UnboundedSender<Report>,
    ) -> Self {
        let (tx, rx) = mpsc::unbounded_channel();
        let (initiated_tx, initiated_rx) = mpsc::unbounded_channel();
        let actor = Actor {
            spawner,
            config,
            reports,
            rx,
            proc: None,
            procs: Procs::default(),
            events: None,
            sessions: BTreeMap::new(),
            secrets: Arc::default(),
            generation: 0,
            initiated_tx,
            initiated_rx,
        };
        tokio::spawn(actor.run());
        Self { tx }
    }

    pub fn start(&self, id: &TunnelId, spec: &ConnectSpec) {
        let _ = self.tx.send(Cmd::Start(id.clone(), Box::new(spec.clone())));
    }

    pub fn stop(&self, id: &TunnelId) {
        let _ = self.tx.send(Cmd::Stop(id.clone()));
    }

    pub fn answer(&self, id: &TunnelId, values: AnswerValues) {
        let _ = self.tx.send(Cmd::Answer(id.clone(), values));
    }

    /// Stops every charon process still running; resolves once none is left.
    /// `false`: the adapter task is gone, so what it ran is unknown.
    pub async fn drain(&self) -> bool {
        let (tx, rx) = oneshot::channel();
        self.tx.send(Cmd::Drain(tx)).is_ok() && rx.await.is_ok()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Step {
    Psk,
    Creds,
    /// Loaded and initiated; waiting for the CHILD_SA.
    Connecting,
    Up,
    /// Failure reported; waiting for the driver's stop.
    Failed,
}

struct Session {
    conn: String,
    ipsec: Ipsec,
    step: Step,
    psk: Option<Zeroizing<String>>,
    /// conn, shared keys loaded into charon.
    loaded: bool,
    ike_sas: BTreeSet<String>,
    children: BTreeSet<String>,
    last: Option<Pushed>,
    /// Tells this session's initiate result from an earlier one's.
    generation: u64,
    /// The initiate waiting on its own connection.
    initiating: Option<AbortHandle>,
}

impl Drop for Session {
    fn drop(&mut self) {
        if let Some(task) = self.initiating.take() {
            task.abort();
        }
    }
}

struct Proc {
    handle: Handle,
    vici: Client,
    stopping: bool,
    /// The VICI connection closed while charon ran.
    lost: bool,
}

/// Secret values of every session, for the sync redactor (never the
/// Tunnels lock).
type SecretSet = Arc<Mutex<BTreeMap<TunnelId, Vec<Zeroizing<String>>>>>;

struct Actor {
    spawner: Arc<dyn Spawner>,
    config: Config,
    reports: mpsc::UnboundedSender<Report>,
    rx: mpsc::UnboundedReceiver<Cmd>,
    proc: Option<Proc>,
    procs: Procs,
    events: Option<Events>,
    sessions: BTreeMap<TunnelId, Session>,
    secrets: SecretSet,
    generation: u64,
    initiated_tx: mpsc::UnboundedSender<Initiated>,
    initiated_rx: mpsc::UnboundedReceiver<Initiated>,
}

/// An initiate's end: `Err` = the attempt failed, with its class.
struct Initiated {
    id: TunnelId,
    generation: u64,
    outcome: Result<(), FailureClass>,
}

enum Got {
    Initiated(Initiated),
    Cmd(Option<Cmd>),
    Event(Option<(String, Message)>),
    Exit(Exit),
}

async fn next_event(events: &mut Option<Events>) -> Option<(String, Message)> {
    match events {
        Some(rx) => rx.recv().await,
        None => std::future::pending().await,
    }
}

async fn next_exit(handle: Option<&Handle>) -> Exit {
    match handle {
        Some(h) => h.exited().await,
        None => std::future::pending().await,
    }
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|p| p.into_inner())
}

impl Actor {
    async fn run(mut self) {
        loop {
            let handle = self.proc.as_ref().map(|p| p.handle.clone());
            let mut events = self.events.take();
            let got = tokio::select! {
                Some(done) = self.initiated_rx.recv() => Got::Initiated(done),
                cmd = self.rx.recv() => Got::Cmd(cmd),
                ev = next_event(&mut events) => Got::Event(ev),
                exit = next_exit(handle.as_ref()) => Got::Exit(exit),
            };
            self.events = events;
            match got {
                Got::Initiated(done) => self.initiated(done),
                Got::Cmd(Some(cmd)) => self.command(cmd).await,
                Got::Cmd(None) => break,
                Got::Event(Some((name, msg))) => self.event(&name, &msg).await,
                Got::Event(None) => {
                    self.events = None;
                    if let Some(p) = self.proc.as_mut()
                        && !p.stopping
                    {
                        tracing::warn!("charon closed VICI; stopping it");
                        p.lost = true;
                        p.handle.request_stop();
                    }
                }
                Got::Exit(exit) => self.exited(exit),
            }
        }
        if let Some(p) = self.proc.take() {
            p.handle.stop().await;
        }
    }

    fn report(&self, id: &TunnelId, event: EngineEvent) {
        let _ = self.reports.send(Report::Tunnel {
            id: id.clone(),
            event,
        });
    }

    fn fail(&mut self, id: &TunnelId, class: FailureClass) {
        if let Some(s) = self.sessions.get_mut(id)
            && s.step != Step::Failed
        {
            s.step = Step::Failed;
            self.report(id, EngineEvent::Failed(class));
        }
    }

    async fn command(&mut self, cmd: Cmd) {
        match cmd {
            Cmd::Start(id, spec) => self.start(id, *spec).await,
            Cmd::Stop(id) => self.stop(&id).await,
            Cmd::Answer(id, values) => self.answer(&id, values).await,
            Cmd::Drain(tx) => {
                // Asked to stop: its exit is no crash.
                if let Some(p) = self.proc.as_mut() {
                    p.stopping = true;
                }
                let done = self.procs.drain();
                tokio::spawn(async move {
                    done.await;
                    let _ = tx.send(());
                });
            }
        }
    }

    async fn start(&mut self, id: TunnelId, spec: ConnectSpec) {
        // Reconnect: a fresh session for the same Tunnel.
        self.teardown(&id).await;
        let Some(ipsec) = spec.ipsec else {
            tracing::warn!(tunnel = %id.0, "IPsec Tunnel without [ipsec] settings");
            self.report(&id, EngineEvent::Failed(FailureClass::Unclassified));
            return;
        };
        let session = Session {
            conn: conn_name(&id),
            ipsec,
            step: Step::Psk,
            psk: None,
            loaded: false,
            ike_sas: BTreeSet::new(),
            children: BTreeSet::new(),
            last: None,
            generation: self.generation,
            initiating: None,
        };
        self.generation += 1;
        self.sessions.insert(id.clone(), session);
        if let Err(e) = self.ensure_running().await {
            tracing::warn!(tunnel = %id.0, error = %e, "charon start failed");
            self.fail(&id, FailureClass::Unclassified);
            return;
        }
        self.report(&id, EngineEvent::Prompt(psk_prompt()));
    }

    async fn answer(&mut self, id: &TunnelId, mut values: AnswerValues) {
        let Some(s) = self.sessions.get_mut(id) else {
            return;
        };
        let take = |values: &mut AnswerValues, k: &str| {
            values
                .0
                .get_mut(k)
                .map(|v| Zeroizing::new(std::mem::take(v)))
        };
        match s.step {
            Step::Psk => {
                let Some(psk) = take(&mut values, "psk") else {
                    return self.fail(id, FailureClass::Unclassified);
                };
                lock(&self.secrets)
                    .entry(id.clone())
                    .or_default()
                    .push(psk.clone());
                s.psk = Some(psk);
                s.step = Step::Creds;
                let prompt = creds_prompt(s.ipsec.ike);
                self.report(id, EngineEvent::Prompt(prompt));
            }
            Step::Creds => {
                let (Some(user), Some(password)) =
                    (take(&mut values, "username"), take(&mut values, "password"))
                else {
                    return self.fail(id, FailureClass::Unclassified);
                };
                // V51: charon logs the XAuth/EAP identity (B59).
                lock(&self.secrets)
                    .entry(id.clone())
                    .or_default()
                    .extend([user.clone(), password.clone()]);
                s.step = Step::Connecting;
                if let Err(e) = self.connect(id, &user, &password).await {
                    tracing::warn!(tunnel = %id.0, error = %e, "charon refused the connection");
                    self.fail(id, FailureClass::Unclassified);
                }
            }
            _ => tracing::debug!(tunnel = %id.0, "answer with no charon prompt open"),
        }
    }

    /// Secrets, connection, initiate. The answer comes back as events.
    async fn connect(
        &mut self,
        id: &TunnelId,
        user: &str,
        password: &str,
    ) -> Result<(), crate::vici::ViciError> {
        let s = self.sessions.get_mut(id).expect("session");
        let Some(p) = self.proc.as_ref() else {
            return Err(crate::vici::ViciError::Closed);
        };
        let psk = s.psk.take().unwrap_or_default();
        s.loaded = true;
        let conn = s.conn.clone();
        let user_type = match s.ipsec.ike {
            Ike::V1(_) => "XAUTH",
            Ike::V2 => "EAP",
        };
        p.vici
            .call(
                "load-shared",
                Message::new()
                    .kv("id", format!("{conn}-psk"))
                    .kv("type", "IKE")
                    .kv("data", psk.as_bytes())
                    .list("owners", owners(&s.ipsec, None)),
            )
            .await?;
        p.vici
            .call(
                "load-shared",
                Message::new()
                    .kv("id", format!("{conn}-user"))
                    .kv("type", user_type)
                    .kv("data", password.as_bytes())
                    .list("owners", owners(&s.ipsec, Some(user))),
            )
            .await?;
        p.vici
            .call("load-conn", load_conn(&conn, &s.ipsec, user))
            .await?;
        let generation = s.generation;
        let (path, tx, id) = (
            self.config.vici_path(),
            self.initiated_tx.clone(),
            id.clone(),
        );
        let task = tokio::spawn(async move {
            let outcome = initiate(&path, &conn).await;
            let _ = tx.send(Initiated {
                id,
                generation,
                outcome,
            });
        });
        s.initiating = Some(task.abort_handle());
        Ok(())
    }

    /// A failed initiate ends the attempt unless an event already did.
    fn initiated(&mut self, done: Initiated) {
        let Some(s) = self.sessions.get_mut(&done.id) else {
            return;
        };
        if s.generation != done.generation {
            return;
        }
        s.initiating = None;
        if let Err(class) = done.outcome
            && s.step == Step::Connecting
        {
            tracing::warn!(tunnel = %done.id.0, ?class, "charon could not establish the Tunnel");
            self.fail(&done.id, class);
        }
    }

    async fn stop(&mut self, id: &TunnelId) {
        self.teardown(id).await;
        if self.sessions.is_empty()
            && let Some(p) = self.proc.as_mut()
            && !p.stopping
        {
            p.stopping = true;
            p.handle.request_stop();
        }
    }

    /// Removes the session and whatever it loaded into charon.
    async fn teardown(&mut self, id: &TunnelId) {
        let Some(s) = self.sessions.remove(id) else {
            return;
        };
        lock(&self.secrets).remove(id);
        let Some(p) = self.proc.as_ref().filter(|p| s.loaded && !p.stopping) else {
            return;
        };
        let conn = &s.conn;
        let calls = [
            (
                "terminate",
                Message::new()
                    .kv("ike", conn)
                    .kv("timeout", "-1")
                    .kv("force", "yes"),
            ),
            ("unload-conn", Message::new().kv("name", conn)),
            (
                "unload-shared",
                Message::new().kv("id", format!("{conn}-psk")),
            ),
            (
                "unload-shared",
                Message::new().kv("id", format!("{conn}-user")),
            ),
        ];
        for (cmd, msg) in calls {
            if let Err(e) = p.vici.call(cmd, msg).await {
                tracing::debug!(tunnel = %id.0, error = %e, "charon cleanup step failed");
            }
        }
    }

    async fn ensure_running(&mut self) -> Result<(), String> {
        if let Some(p) = &self.proc {
            if !p.stopping {
                return Ok(());
            }
            // Started while stopping: let it finish first.
            let exit = p.handle.exited().await;
            self.exited(exit);
        }
        let conf = self.config.conf_path();
        let vici = self.config.vici_path();
        write_private(&conf, strongswan_conf(&self.config).as_bytes())
            .map_err(|e| format!("{}: {e}", conf.display()))?;
        for stale in [vici.clone(), self.config.runtime_dir.join("charon.pid")] {
            let _ = std::fs::remove_file(stale);
        }
        let secrets = self.secrets.clone();
        let redact: Redact = Arc::new(move |line: &str| redact(&secrets, line));
        let mut spawn = Spawn::new(Vec::new(), redact);
        spawn.env = vec![(OsString::from("STRONGSWAN_CONF"), conf.into_os_string())];
        let running = self.spawner.spawn(Engine::Charon, spawn)?;
        self.procs.track(&running.handle);
        let handle = running.handle;
        let deadline = tokio::time::Instant::now() + self.config.vici_wait;
        let (client, events) = loop {
            match Client::connect(&vici).await {
                Ok(c) => break c,
                Err(e) if tokio::time::Instant::now() >= deadline => {
                    handle.request_stop();
                    return Err(format!("charon VICI not up: {e}"));
                }
                Err(_) => tokio::time::sleep(Duration::from_millis(50)).await,
            }
        };
        for event in ["ike-updown", "child-updown", "alert"] {
            if let Err(e) = client.register(event).await {
                handle.request_stop();
                return Err(e.to_string());
            }
        }
        self.proc = Some(Proc {
            handle,
            vici: client,
            stopping: false,
            lost: false,
        });
        self.events = Some(events);
        Ok(())
    }

    fn exited(&mut self, exit: Exit) {
        let Some(p) = self.proc.take() else {
            return;
        };
        self.events = None;
        if exit.requested && p.stopping && !p.lost {
            tracing::info!("charon stopped");
            return;
        }
        // V34: one report listing every Tunnel charon carried.
        tracing::warn!(code = ?exit.code, signal = ?exit.signal, "charon exited");
        let tunnels: Vec<TunnelId> = self.sessions.keys().cloned().collect();
        self.sessions.clear();
        lock(&self.secrets).clear();
        if !tunnels.is_empty() {
            let _ = self.reports.send(Report::Crashed {
                engine: Engine::Charon,
                tunnels,
            });
        }
    }

    fn by_conn(&self, conn: &str) -> Option<TunnelId> {
        self.sessions
            .iter()
            .find(|(_, s)| s.conn == conn)
            .map(|(id, _)| id.clone())
    }

    async fn event(&mut self, name: &str, msg: &Message) {
        let up = msg.str("up") == Some("yes");
        match name {
            "alert" => {
                let Some(class) = msg.str("type").and_then(classify_alert) else {
                    return;
                };
                let conns: Vec<String> = msg
                    .sub("ike-sa")
                    .map(|m| m.sections().map(|(c, _)| c.to_owned()).collect())
                    .unwrap_or_default();
                for conn in conns {
                    if let Some(id) = self.by_conn(&conn) {
                        tracing::info!(tunnel = %id.0, alert = msg.str("type"), "charon alert");
                        self.fail(&id, class);
                    }
                }
            }
            "ike-updown" => {
                for (conn, ike) in msg.sections() {
                    let Some(id) = self.by_conn(conn) else {
                        continue;
                    };
                    let uid = ike.str("uniqueid").unwrap_or_default().to_owned();
                    let s = self.sessions.get_mut(&id).expect("found");
                    if up {
                        s.ike_sas.insert(uid);
                    } else if s.ike_sas.remove(&uid) && s.ike_sas.is_empty() {
                        // Gateway delete, DPD, expiry: reconnect (D8).
                        self.fail(&id, FailureClass::Transport);
                    }
                }
            }
            "child-updown" => {
                for (conn, ike) in msg.sections() {
                    let Some(id) = self.by_conn(conn) else {
                        continue;
                    };
                    self.child(&id, ike, up);
                }
            }
            _ => {}
        }
    }

    fn child(&mut self, id: &TunnelId, ike: &Message, up: bool) {
        let s = self.sessions.get_mut(id).expect("found");
        if s.step == Step::Failed {
            return;
        }
        let uids: Vec<String> = ike
            .sub("child-sas")
            .map(|c| {
                c.sections()
                    .map(|(name, child)| child.str("uniqueid").unwrap_or(name).to_owned())
                    .collect()
            })
            .unwrap_or_default();
        if !up {
            let had = !s.children.is_empty();
            for uid in &uids {
                s.children.remove(uid);
            }
            if had && s.children.is_empty() {
                self.fail(id, FailureClass::Transport);
            }
            return;
        }
        s.children.extend(uids);
        let Some(pushed) = pushed(&s.ipsec, ike) else {
            tracing::warn!(tunnel = %id.0, "Gateway assigned no virtual IP");
            return self.fail(id, FailureClass::Unclassified);
        };
        if s.step == Step::Up && s.last.as_ref() == Some(&pushed) {
            return;
        }
        s.step = Step::Up;
        s.last = Some(pushed.clone());
        self.report(id, EngineEvent::Configured(pushed));
    }
}

/// Runs `initiate` for `conn` on a connection of its own and waits for the
/// result. charon queues each connection's events in order, so every alert
/// and log line raised before the answer is read by then.
async fn initiate(path: &Path, conn: &str) -> Result<(), FailureClass> {
    let Ok((client, mut events)) = Client::connect(path).await else {
        return Err(FailureClass::Unclassified);
    };
    for event in ["alert", "log"] {
        if client.register(event).await.is_err() {
            return Err(FailureClass::Unclassified);
        }
    }
    let msg = Message::new()
        .kv("child", conn)
        .kv("ike", conn)
        .kv("timeout", "0")
        .kv("init-limits", "no");
    let reply = client.request("initiate", msg);
    tokio::pin!(reply);
    let mut watch = InitiateWatch::new(conn);
    let mut open = true;
    // Events are read while the initiate waits: charon answers a rejecting
    // FortiGate's XAuth re-ask and then waits ~30 s for nothing (B45).
    let reply = loop {
        tokio::select! {
            biased;
            reply = &mut reply => break reply,
            event = events.recv(), if open => match event {
                Some((name, msg)) if watch.see(&name, &msg) => {
                    tracing::info!(conn, "Gateway asked for XAuth again: credentials rejected");
                    return Err(FailureClass::Auth);
                }
                Some(_) => {}
                None => open = false,
            },
        }
    };
    while let Ok((name, msg)) = events.try_recv() {
        watch.see(&name, &msg);
    }
    let class = watch.class();
    match reply {
        Ok(m) if m.str("success") == Some("yes") => Ok(()),
        Ok(m) => {
            tracing::info!(conn, errmsg = m.str("errmsg"), "charon initiate failed");
            Err(class.unwrap_or(FailureClass::Unclassified))
        }
        Err(e) => {
            tracing::warn!(conn, error = %e, "charon initiate lost");
            Err(class.unwrap_or(FailureClass::Unclassified))
        }
    }
}

/// What one initiate's events say so far (B13, B45): the first failure
/// class seen, and the XAuth requests charon answered for this conn.
pub struct InitiateWatch {
    conn: String,
    class: Option<FailureClass>,
    answered: BTreeSet<String>,
}

impl InitiateWatch {
    pub fn new(conn: &str) -> Self {
        Self {
            conn: conn.to_owned(),
            class: None,
            answered: BTreeSet::new(),
        }
    }

    /// Reads one event. `true`: the Gateway asked for XAuth credentials
    /// again in a new exchange after charon answered (V40): FortiGate's way
    /// of rejecting them, so the attempt ends now as Auth. A retransmit
    /// keeps its message id and is no re-ask.
    pub fn see(&mut self, name: &str, msg: &Message) -> bool {
        if self.class.is_none() {
            self.class = initiate_class(&self.conn, name, msg);
        }
        if name != "log" || msg.str("ikesa-name") != Some(self.conn.as_str()) {
            return false;
        }
        let line = msg.str("msg").unwrap_or_default();
        if let Some(mid) = xauth_exchange(line, "generating TRANSACTION response ", "CPRP(") {
            self.answered.insert(mid.to_owned());
        } else if let Some(mid) = xauth_exchange(line, "parsed TRANSACTION request ", "CPRQ(") {
            return !self.answered.is_empty() && !self.answered.contains(mid);
        }
        false
    }

    pub fn class(&self) -> Option<FailureClass> {
        self.class
    }
}

/// The message id of charon's `<prefix><mid> [ … <cp>X_USER X_PWD) ]` log
/// line when its config payload carries XAuth user or password attributes.
fn xauth_exchange<'a>(line: &'a str, prefix: &str, cp: &str) -> Option<&'a str> {
    let rest = line.strip_prefix(prefix)?;
    let (mid, payloads) = rest.split_once(' ')?;
    let attrs = &payloads[payloads.find(cp)? + cp.len()..];
    let attrs = &attrs[..attrs.find(')')?];
    attrs
        .split_whitespace()
        .any(|a| a == "X_USER" || a == "X_PWD")
        .then_some(mid)
}

/// What an event seen during an initiate says about its failure: an alert
/// naming the conn, or charon's log line for a rejected XAuth / EAP login
/// (charon raises no alert for those).
pub fn initiate_class(conn: &str, name: &str, msg: &Message) -> Option<FailureClass> {
    match name {
        "alert" => {
            let ours = msg
                .sub("ike-sa")
                .is_some_and(|m| m.sections().any(|(c, _)| c == conn));
            if ours {
                msg.str("type").and_then(classify_alert)
            } else {
                None
            }
        }
        "log" if msg.str("ikesa-name") == Some(conn) => {
            let line = msg.str("msg").unwrap_or_default();
            let rejected = (line.starts_with("XAuth authentication of")
                && line.ends_with("failed"))
                || line.contains("EAP authentication failed")
                || line.starts_with("EAP-MS-CHAPv2 verification failed")
                || line.starts_with("EAP-MS-CHAPv2 failed with error");
            rejected.then_some(FailureClass::Auth)
        }
        _ => None,
    }
}

/// Root-only file, replaced whole (0600 even if an old one was wider).
fn write_private(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let _ = std::fs::remove_file(path);
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)?;
    f.write_all(bytes)?;
    f.sync_all()
}

fn redact(secrets: &SecretSet, line: &str) -> String {
    let mut out = line.to_owned();
    for values in lock(secrets).values() {
        for v in values.iter().filter(|v| !v.is_empty()) {
            if out.contains(v.as_str()) {
                out = out.replace(v.as_str(), "<redacted>");
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn alert_classes() {
        for (alert, class) in [
            ("local-auth-failed", Some(FailureClass::Auth)),
            ("peer-auth-failed", Some(FailureClass::Auth)),
            ("authorization-failed", Some(FailureClass::Auth)),
            ("peer-init-unreachable", Some(FailureClass::Transport)),
            ("retransmit-send-timeout", Some(FailureClass::Transport)),
            ("half-open-timeout", Some(FailureClass::Transport)),
            ("peer-addr-failed", Some(FailureClass::Transport)),
            ("proposal-mismatch-ike", Some(FailureClass::Unclassified)),
            ("ts-mismatch", Some(FailureClass::Unclassified)),
            ("vip-failure", Some(FailureClass::Unclassified)),
            ("cert-expired", Some(FailureClass::Unclassified)),
            ("ts-narrowed", None),
            ("retransmit-send", None),
            ("shutdown-signal", None),
        ] {
            assert_eq!(classify_alert(alert), class, "{alert}");
        }
    }

    #[test]
    fn selectors_as_nets() {
        let n = |s: &str| s.parse::<IpNet>().unwrap();
        assert_eq!(selector_nets("10.1.0.0/16"), [n("10.1.0.0/16")]);
        assert_eq!(selector_nets("10.1.2.3"), [n("10.1.2.3/32")]);
        assert_eq!(selector_nets("10.0.0.0..10.0.0.255"), [n("10.0.0.0/24")]);
        assert_eq!(selector_nets("fd00::..fd00::1"), [n("fd00::/127")]);
        assert!(selector_nets("10.1.0.0/16[tcp/443]").is_empty(), "narrowed");
        assert!(
            selector_nets("10.0.0.1..fd00::1").is_empty(),
            "mixed family"
        );
        assert!(selector_nets("dynamic").is_empty());
    }

    #[test]
    fn domains_filtered() {
        assert_eq!(
            dns_domains(["a.example, B.Example.", "c.example a.example"]),
            ["a.example", "b.example", "c.example"]
        );
        assert!(
            dns_domains(["", "..", ".x", "a..b", "x y;z", "ü.example"])
                .iter()
                .all(|d| d == "x")
        );
    }

    #[test]
    fn owners_by_remote_id() {
        let mut ipsec = Ipsec {
            gateway: "gw".into(),
            ike: Ike::V2,
            ike_proposals: Vec::new(),
            esp_proposals: Vec::new(),
            local_id: None,
            remote_id: None,
            dpd_s: None,
            ike_lifetime_s: None,
            esp_lifetime_s: None,
            fragmentation: None,
        };
        assert!(owners(&ipsec, None).is_empty(), "none = %any");
        assert_eq!(owners(&ipsec, Some("alice")), ["alice"]);
        ipsec.remote_id = Some("gw.example".into());
        assert_eq!(owners(&ipsec, None), ["gw.example"]);
        assert_eq!(owners(&ipsec, Some("alice")), ["alice", "gw.example"]);
        let conn = load_conn("c", &ipsec, "alice");
        let peer = conn.sub("c").unwrap();
        assert_eq!(peer.str("version"), Some("2"));
        assert_eq!(peer.get("aggressive"), None);
        assert_eq!(
            peer.sub("local-1").and_then(|l| l.str("eap_id")),
            Some("alice")
        );
        assert_eq!(
            peer.sub("remote-1").and_then(|r| r.str("id")),
            Some("gw.example")
        );
    }

    /// V42: charon gets the Profile's fragmentation, or its default by IKE
    /// version (v1 `no`: B47; v2 `yes`).
    #[test]
    fn ike_fragmentation_setting() {
        use tunnelkeeper_profile::Fragmentation;
        let mut ipsec = Ipsec {
            gateway: "gw".into(),
            ike: Ike::V1(IkeMode::Aggressive),
            ike_proposals: Vec::new(),
            esp_proposals: Vec::new(),
            local_id: None,
            remote_id: None,
            dpd_s: None,
            ike_lifetime_s: None,
            esp_lifetime_s: None,
            fragmentation: None,
        };
        let sent = |ipsec: &Ipsec| {
            load_conn("c", ipsec, "alice")
                .sub("c")
                .and_then(|p| p.str("fragmentation"))
                .map(str::to_owned)
        };
        assert_eq!(sent(&ipsec).as_deref(), Some("no"), "v1 unset");
        ipsec.fragmentation = Some(Fragmentation::Force);
        assert_eq!(sent(&ipsec).as_deref(), Some("force"), "v1 verbatim");
        ipsec.ike = Ike::V2;
        ipsec.fragmentation = None;
        assert_eq!(sent(&ipsec).as_deref(), Some("yes"), "v2 unset");
        ipsec.fragmentation = Some(Fragmentation::Accept);
        assert_eq!(sent(&ipsec).as_deref(), Some("accept"), "v2 verbatim");
    }

    #[test]
    fn redactor_hides_every_session_secret() {
        let set: SecretSet = Arc::default();
        lock(&set).insert(
            TunnelId::new(1, 1),
            vec![Zeroizing::new("pw1".into()), Zeroizing::new(String::new())],
        );
        lock(&set).insert(TunnelId::new(1, 2), vec![Zeroizing::new("k2".into())]);
        assert_eq!(redact(&set, "x pw1 k2 y"), "x <redacted> <redacted> y");
    }
}
