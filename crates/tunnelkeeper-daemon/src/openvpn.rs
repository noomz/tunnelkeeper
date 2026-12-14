//! openvpn2 adapter (§C.engine T24): one openvpn per Tunnel, driven over a
//! management socket the Daemon binds and openvpn dials into. One task
//! owns every openvpn; the driver calls [`Openvpn2`] while holding the
//! Tunnels lock, so those calls only enqueue. Results go back as
//! [`Report`]s.
//!
//! - Config = Profile body (+ inline cert/key when the Profile says
//!   `client_cert`) through a pipe at `/dev/fd/3`: never argv, never disk
//!   (V5). Forced options after it: `-noexec`, `--dns-updown disable`
//!   (V2), `--verb 3` (push data, no secrets), `--persist-tun`, priv drop.
//! - `--management-hold` re-arms at every restart: a transport failure
//!   leaves openvpn held with its tun (V23, B14); the next `start` releases it.
//! - Prompts come over management; answers go back as `username`/`password`.
//!   A re-ask while up (`auth-nocache`, renegotiation) is a re-auth.
//! - Push data from the PUSH_REPLY log lines + `>STATE` CONNECTED.
//! - Failures classified from the restart line openvpn sends (B15); an exit
//!   nothing classified is a crash (V34).
//! - A restart whose push changed makes openvpn reopen its tun as nobody,
//!   which macOS refuses (B46): the Daemon replaces that openvpn with a
//!   fresh one on the same tun instead (V41).

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::os::fd::OwnedFd;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use ipnet::{IpNet, Ipv4Net, Ipv6Net};
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::UnixListener;
use tokio::net::unix::OwnedWriteHalf;
use tokio::sync::{mpsc, oneshot};
use tunnelkeeper_api::wire::{AnswerValues, Engine, PromptField, PromptKind, TunnelId};
use tunnelkeeper_profile::Openvpn;
use zeroize::Zeroizing;

use crate::charon::dns_domains;
use crate::engine::{EngineEvent, FailureClass, PromptRequest, Pushed, Report};
use crate::launcher::{Exit, Handle, Procs, Redact, Spawn, Spawner};
use crate::tunnel::ConnectSpec;

/// How long openvpn gets to dial into its management socket.
pub const MGMT_WAIT: Duration = Duration::from_secs(5);
/// openvpn is about to reopen its tun as nobody (init.c `do_up`, B46).
const TUN_REOPEN: &str = "NOTE: Pulled options changed on restart";

/// After openvpn exits: how long its last management lines may take.
const DRAIN_WAIT: Duration = Duration::from_secs(1);
/// Longest management line kept; the rest of a longer one is dropped.
const MAX_LINE: usize = 64 * 1024;
/// The fd the config pipe appears as in openvpn.
pub const CONFIG_FD: i32 = 3;

#[derive(Debug, Clone)]
pub struct Config {
    /// Root-only (0700) dir holding the management sockets.
    pub sock_dir: PathBuf,
    /// `--user` / `--group` openvpn drops to.
    pub user: String,
    pub group: String,
    pub mgmt_wait: Duration,
}

impl Config {
    pub fn new(runtime_dir: &Path) -> Self {
        Self {
            sock_dir: runtime_dir.join("openvpn"),
            user: "nobody".into(),
            group: nobody_group(),
            mgmt_wait: MGMT_WAIT,
        }
    }

    pub fn sock_path(&self, id: &TunnelId) -> PathBuf {
        self.sock_dir
            .join(format!("{}.sock", id.0.replace('.', "-")))
    }
}

/// `nobody`'s primary group: `nogroup` on Debian, `nobody` on Arch and
/// macOS. openvpn refuses to start on an unknown group.
pub fn nobody_group() -> String {
    nix::unistd::User::from_name("nobody")
        .ok()
        .flatten()
        .and_then(|u| nix::unistd::Group::from_gid(u.gid).ok().flatten())
        .map(|g| g.name)
        .unwrap_or_else(|| "nobody".into())
}

/// openvpn's argv. Later options win over the config read at `--config`,
/// so these hold whatever the Profile says. No secret here (V5).
pub fn args(config: &Config, tun: &str, sock: &Path) -> Vec<OsString> {
    let config_path = format!("/dev/fd/{CONFIG_FD}");
    let mut a: Vec<OsString> = vec!["--config".into(), config_path.into()];
    let fixed = [
        "--client",
        "--auth-retry",
        "none",
        "--persist-tun",
        "--route-noexec",
        "--ifconfig-noexec",
        "--dns-updown",
        "disable",
        "--disable-dco",
        "--verb",
        "3",
        "--mute",
        "0",
        "--suppress-timestamps",
        "--management-client",
        "--management-hold",
        "--management-query-passwords",
    ];
    a.extend(fixed.iter().map(OsString::from));
    a.extend([
        "--management".into(),
        sock.as_os_str().to_owned(),
        "unix".into(),
    ]);
    if tun.starts_with("utun") {
        // macOS: openvpn opens the utun unit the Daemon reserved.
        a.extend(["--dev", "tun", "--dev-node", tun].map(OsString::from));
    } else {
        // Linux: attach to the Daemon's persistent tun by name.
        a.extend(["--dev", tun, "--dev-type", "tun"].map(OsString::from));
    }
    a.extend(
        [
            "--user",
            config.user.as_str(),
            "--group",
            config.group.as_str(),
        ]
        .map(OsString::from),
    );
    a
}

/// What goes down the config pipe: the Profile body, then the client cert
/// and key as inline blocks. Zeroed on drop.
pub fn config_text(openvpn: &Openvpn, cert: Option<(&str, &str)>) -> Zeroizing<String> {
    let extra = cert.map_or(0, |(c, k)| c.len() + k.len() + 64);
    let mut s = Zeroizing::new(String::with_capacity(openvpn.config.len() + 1 + extra));
    s.push_str(&openvpn.config);
    if !s.ends_with('\n') {
        s.push('\n');
    }
    if let Some((cert, key)) = cert {
        for (tag, body) in [("cert", cert), ("key", key)] {
            s.push('<');
            s.push_str(tag);
            s.push_str(">\n");
            s.push_str(body.trim_end_matches(['\r', '\n']));
            s.push_str("\n</");
            s.push_str(tag);
            s.push_str(">\n");
        }
    }
    s
}

/// A cert or key from a Client: PEM text only. No `<` anywhere, so no line
/// can close the inline block and slip a directive into the config.
pub fn is_pem(s: &str) -> bool {
    s.len() <= 64 * 1024
        && s.contains("-----BEGIN ")
        && s.lines().all(|l| {
            l.len() <= 255
                && l.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"+/=-:,. \r".contains(&b))
        })
}

/// A value as one management argument: double-quoted, backslash and double
/// quote escaped. None: a line break or NUL cannot be sent.
pub fn quote(value: &str) -> Option<Zeroizing<String>> {
    if value.bytes().any(|b| matches!(b, b'\n' | b'\r' | 0)) {
        return None;
    }
    let mut out = Zeroizing::new(String::with_capacity(value.len() * 2 + 2));
    out.push('"');
    for c in value.chars() {
        if c == '\\' || c == '"' {
            out.push('\\');
        }
        out.push(c);
    }
    out.push('"');
    Some(out)
}

/// One `>STATE:` line:
/// `ts,NAME,detail,tun_ip4,remote_ip,remote_port,local_ip,local_port[,tun_ip6]`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct State {
    pub name: String,
    pub detail: String,
    pub tun4: Option<Ipv4Addr>,
    pub remote: Option<IpAddr>,
    pub tun6: Option<Ipv6Addr>,
}

pub fn parse_state(rest: &str) -> Option<State> {
    let f: Vec<&str> = rest.split(',').collect();
    if f.len() < 3 {
        return None;
    }
    let at = |i: usize| f.get(i).copied().unwrap_or("");
    Some(State {
        name: f[1].to_owned(),
        detail: f[2].to_owned(),
        tun4: at(3).parse().ok(),
        remote: at(4).parse().ok(),
        tun6: at(8).parse().ok(),
    })
}

/// The options of one PUSH_REPLY part (push-continuation splits a reply).
pub fn push_options(log_msg: &str) -> Option<Vec<String>> {
    let body = log_msg
        .strip_prefix("PUSH: Received control message: '")?
        .strip_suffix('\'')?;
    let mut it = body.split(',');
    if it.next()? != "PUSH_REPLY" {
        return None;
    }
    Some(
        it.map(str::trim)
            .filter(|s| !s.is_empty() && !s.starts_with("push-continuation"))
            .map(str::to_owned)
            .collect(),
    )
}

fn add(v: &mut Vec<IpNet>, n: IpNet) {
    if !v.contains(&n) {
        v.push(n);
    }
}

/// `Configured` from what the server pushed and the CONNECTED state.
pub fn pushed(options: &[String], state: &State) -> Pushed {
    let mut subnet = false;
    let mut ifconfig: Option<(Ipv4Addr, Ipv4Addr)> = None;
    let mut addresses: Vec<IpNet> = Vec::new();
    let mut routes: Vec<IpNet> = Vec::new();
    let mut dhcp_dns: Vec<IpAddr> = Vec::new();
    let mut dns_servers: Vec<IpAddr> = Vec::new();
    let mut domains: Vec<&str> = Vec::new();
    for opt in options {
        let t: Vec<&str> = opt.split_whitespace().collect();
        match t.as_slice() {
            ["topology", kind, ..] => subnet = *kind == "subnet",
            ["ifconfig", a, b, ..] => {
                if let (Ok(a), Ok(b)) = (a.parse(), b.parse()) {
                    ifconfig = Some((a, b));
                }
            }
            ["ifconfig-ipv6", a, ..] => {
                if let Ok(net) = a.parse::<Ipv6Net>() {
                    add(&mut addresses, IpNet::V6(net));
                }
            }
            ["route", _, _, "net_gateway", ..] | ["route-ipv6", _, "net_gateway", ..] => {
                tracing::warn!(option = %opt, "pushed net_gateway route dropped (no exclusion slot)");
            }
            ["route", net, rest @ ..] => {
                let mask = rest.first().copied().unwrap_or("255.255.255.255");
                let prefix = mask
                    .parse::<Ipv4Addr>()
                    .ok()
                    .and_then(|m| ipnet::ipv4_mask_to_prefix(m).ok());
                let net = net
                    .parse::<Ipv4Addr>()
                    .ok()
                    .zip(prefix)
                    .and_then(|(n, p)| Ipv4Net::new(n, p).ok());
                match net {
                    Some(n) => add(&mut routes, IpNet::V4(n.trunc())),
                    None => tracing::warn!(option = %opt, "pushed route not understood"),
                }
            }
            ["route-ipv6", net, ..] => match net.parse::<Ipv6Net>() {
                Ok(n) => add(&mut routes, IpNet::V6(n.trunc())),
                Err(_) => tracing::warn!(option = %opt, "pushed route not understood"),
            },
            ["redirect-gateway", flags @ ..] => {
                if !flags.contains(&"!ipv4") {
                    add(&mut routes, "0.0.0.0/0".parse().expect("net"));
                }
                if flags.contains(&"ipv6") {
                    add(&mut routes, "::/0".parse().expect("net"));
                }
            }
            ["dhcp-option", kind, v, ..] => match kind.to_ascii_uppercase().as_str() {
                "DNS" | "DNS6" => dhcp_dns.extend(v.parse::<IpAddr>().ok()),
                "DOMAIN" | "DOMAIN-SEARCH" => domains.push(v),
                _ => {}
            },
            ["dns", "server", _, "address", addrs @ ..] => {
                dns_servers.extend(addrs.iter().filter_map(|a| dns_addr(a)));
            }
            ["dns", "server", _, "resolve-domains", ds @ ..]
            | ["dns", "search-domains", ds @ ..] => {
                domains.extend(ds.iter().copied());
            }
            _ => {}
        }
    }
    if let Some((local, other)) = ifconfig {
        let prefix = if subnet {
            ipnet::ipv4_mask_to_prefix(other).unwrap_or(32)
        } else if Ipv4Net::new(local, 30).is_ok_and(|n| n.trunc().contains(&other)) {
            // net30 / p2p: the second address is the peer.
            30
        } else {
            32
        };
        let net = Ipv4Net::new(local, prefix).expect("prefix ≤ 32");
        addresses.insert(0, IpNet::V4(net));
    } else if let Some(ip) = state.tun4 {
        addresses.insert(0, IpNet::from(IpAddr::V4(ip)));
    }
    if !addresses.iter().any(|a| a.addr().is_ipv6())
        && let Some(ip) = state.tun6
    {
        addresses.push(IpNet::from(IpAddr::V6(ip)));
    }
    // openvpn ignores `dhcp-option DNS` once a `dns server` is pushed.
    let mut servers = if dns_servers.is_empty() {
        dhcp_dns
    } else {
        dns_servers
    };
    servers.dedup();
    Pushed {
        gateway: state.remote.map(|ip| ip.to_string()),
        gateway_addr: state.remote,
        addresses,
        routes,
        dns_servers: servers,
        dns_domains: dns_domains(domains),
        selectors: None,
    }
}

/// `10.0.0.1`, `10.0.0.1:53`, `fd00::1`, `[fd00::1]:53`.
fn dns_addr(s: &str) -> Option<IpAddr> {
    if let Ok(ip) = s.parse() {
        return Some(ip);
    }
    if let Some(rest) = s.strip_prefix('[') {
        return rest.split_once(']')?.0.parse().ok();
    }
    s.rsplit_once(':')?
        .0
        .parse::<Ipv4Addr>()
        .ok()
        .map(IpAddr::V4)
}

/// A `RECONNECTING` restart: transport unless it names a credential or a
/// push openvpn could not use. An expired auth-token or a server's temporary
/// reject retries (B15): the retry re-asks and the stored answer is judged
/// again.
pub fn classify_restart(detail: &str) -> FailureClass {
    match detail {
        "private-key-password-failure" | "auth-failure" => FailureClass::Auth,
        "process-push-msg-failed" => FailureClass::Unclassified,
        d if d.starts_with("Offending option") => FailureClass::Unclassified,
        _ => FailureClass::Transport,
    }
}

/// An `EXITING` line. `auth_reason`: what the `Verification Failed` line
/// before it said, if one came.
pub fn classify_exit(detail: &str, auth_reason: Option<&str>) -> FailureClass {
    match (detail, auth_reason) {
        ("auth-failure", Some(r)) if r.contains("CRV1:") => FailureClass::UnsupportedInput,
        ("auth-failure", _) => FailureClass::Auth,
        _ => FailureClass::Unclassified,
    }
}

fn field(name: &str, secret: bool, blob: bool) -> PromptField {
    PromptField {
        name: name.into(),
        label: None,
        secret,
        one_time: false,
        blob,
    }
}

fn prompt(kind: PromptKind, fields: Vec<PromptField>) -> PromptRequest {
    PromptRequest {
        kind,
        fields,
        login_url: None,
        saml_server: None,
        gp_stage: None,
    }
}

pub fn certificate_prompt() -> PromptRequest {
    prompt(
        PromptKind::Certificate,
        vec![field("cert", true, true), field("key", true, true)],
    )
}

pub fn password_prompt() -> PromptRequest {
    prompt(
        PromptKind::Password,
        vec![
            field("username", false, false),
            field("password", true, false),
        ],
    )
}

pub fn passphrase_prompt() -> PromptRequest {
    prompt(
        PromptKind::Passphrase,
        vec![field("passphrase", true, false)],
    )
}

enum Cmd {
    Start(TunnelId, Box<ConnectSpec>, String),
    Stop(TunnelId),
    Hold(TunnelId),
    Answer(TunnelId, AnswerValues),
    Drain(oneshot::Sender<()>),
}

/// Handle to the openvpn2 adapter task.
#[derive(Clone)]
pub struct Openvpn2 {
    tx: mpsc::UnboundedSender<Cmd>,
}

impl Openvpn2 {
    /// Starts the adapter task. It ends, stopping every openvpn, when every
    /// [`Openvpn2`] handle is gone.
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
            draining: false,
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

    /// Transport failure: keep openvpn held with its tun for the next start.
    pub fn hold(&self, id: &TunnelId) {
        let _ = self.tx.send(Cmd::Hold(id.clone()));
    }

    pub fn answer(&self, id: &TunnelId, values: AnswerValues) {
        let _ = self.tx.send(Cmd::Answer(id.clone(), values));
    }

    /// Stops every openvpn process still running; resolves once none is left.
    /// `false`: the adapter task is gone, so what it ran is unknown.
    pub async fn drain(&self) -> bool {
        let (tx, rx) = oneshot::channel();
        self.tx.send(Cmd::Drain(tx)).is_ok() && rx.await.is_ok()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Step {
    /// Waiting for the certificate answer; openvpn not started yet.
    Cert,
    /// Started or released; waiting for CONNECTED.
    Connecting,
    Up,
    /// Re-asked for credentials while up.
    Reauth,
    /// Transport failure reported; held until the next start.
    Held,
    /// Failure reported; waiting for the driver's stop.
    Failed,
    /// Pushed options changed on restart (B46): the old openvpn is
    /// stopping; a fresh one starts once it is gone.
    Respawn,
}

/// What the open prompt asks for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Need {
    Cert,
    Auth,
    Key,
}

struct Proc {
    handle: Handle,
    mgmt: Option<OwnedWriteHalf>,
    /// openvpn sits in `--management-hold`.
    held: bool,
}

struct Session {
    openvpn: Openvpn,
    tun: String,
    /// Tells this openvpn's events from an earlier one's.
    generation: u64,
    step: Step,
    need: Option<Need>,
    proc: Option<Proc>,
    /// A start waits for the next hold to release it.
    release: bool,
    /// PUSH_REPLY options since the last restart.
    push: Vec<String>,
    /// `Verification Failed` seen, with its reason; the restart line decides (B15).
    auth_failed: Option<String>,
}

enum ProcEvent {
    Connected(OwnedWriteHalf),
    Line(String),
    /// Exited (or stopped) before dialing in.
    NoMgmt(Exit),
    Exited(Exit),
    /// The openvpn being replaced (Step::Respawn) is gone.
    Replaced,
}

struct FromProc {
    id: TunnelId,
    generation: u64,
    event: ProcEvent,
}

/// Secret values per Tunnel, for the sync redactor (never the Tunnels lock).
type SecretSet = Arc<Mutex<BTreeMap<TunnelId, Vec<Zeroizing<String>>>>>;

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
    /// Drain asked: no openvpn starts from here on (V38).
    draining: bool,
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|p| p.into_inner())
}

/// `line` with every secret of Tunnel `id` replaced by `<redacted>`.
fn redact(secrets: &SecretSet, id: &TunnelId, line: &str) -> String {
    let set = lock(secrets);
    let mut out = line.to_owned();
    for v in set.get(id).into_iter().flatten() {
        if !v.is_empty() && out.contains(v.as_str()) {
            out = out.replace(v.as_str(), "<redacted>");
        }
    }
    out
}

/// The management socket dir: created 0700, refused unless ours alone.
fn prepare_dir(dir: &Path) -> std::io::Result<()> {
    match std::fs::create_dir(dir) {
        Ok(()) => std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))?,
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
        Err(e) => return Err(e),
    }
    let meta = std::fs::symlink_metadata(dir)?;
    if !meta.is_dir() || meta.mode() & 0o077 != 0 || meta.uid() != nix::unistd::geteuid().as_raw() {
        return Err(std::io::Error::other(format!(
            "{} is not a 0700 dir of ours",
            dir.display()
        )));
    }
    Ok(())
}

/// Next line, CR/LF stripped; None at EOF. Cancel-safe: a partial line
/// stays in `buf`. A line past [`MAX_LINE`] is cut there.
pub(crate) async fn next_line<R: AsyncBufRead + Unpin>(
    r: &mut R,
    buf: &mut Vec<u8>,
) -> Option<String> {
    loop {
        let chunk = r.fill_buf().await.ok()?;
        if chunk.is_empty() {
            return (!buf.is_empty()).then(|| take_line(buf));
        }
        let (used, done) = match chunk.iter().position(|&b| b == b'\n') {
            Some(i) => (i + 1, true),
            None => (chunk.len(), false),
        };
        let room = MAX_LINE.saturating_sub(buf.len());
        buf.extend_from_slice(&chunk[..used.min(room)]);
        r.consume(used);
        if done {
            return Some(take_line(buf));
        }
    }
}

fn take_line(buf: &mut Vec<u8>) -> String {
    let s = String::from_utf8_lossy(buf)
        .trim_end_matches(['\r', '\n'])
        .to_owned();
    buf.clear();
    s
}

/// Accepts openvpn's management connection (raced against its exit), then
/// forwards every line and finally the exit, in that order: lines openvpn
/// wrote before dying come before the exit (auth failure exits 0).
async fn pump(
    listener: UnixListener,
    sock: PathBuf,
    handle: Handle,
    wait: Duration,
    id: TunnelId,
    generation: u64,
    tx: mpsc::UnboundedSender<FromProc>,
) {
    let send = |event| {
        let _ = tx.send(FromProc {
            id: id.clone(),
            generation,
            event,
        });
    };
    let accepted = tokio::select! {
        r = listener.accept() => r.ok().map(|(s, _)| s),
        _ = handle.exited() => None,
        _ = tokio::time::sleep(wait) => None,
    };
    drop(listener);
    let _ = std::fs::remove_file(&sock);
    let Some(stream) = accepted else {
        send(ProcEvent::NoMgmt(handle.stop().await));
        return;
    };
    let (r, w) = stream.into_split();
    send(ProcEvent::Connected(w));
    let mut reader = BufReader::new(r);
    let mut buf = Vec::new();
    loop {
        tokio::select! {
            line = next_line(&mut reader, &mut buf) => match line {
                Some(l) => send(ProcEvent::Line(l)),
                None => break,
            },
            exit = handle.exited() => {
                let _ = tokio::time::timeout(DRAIN_WAIT, async {
                    while let Some(l) = next_line(&mut reader, &mut buf).await {
                        send(ProcEvent::Line(l));
                    }
                })
                .await;
                send(ProcEvent::Exited(exit));
                return;
            }
        }
    }
    // Management closed: openvpn is on its way out.
    let exit = match tokio::time::timeout(wait, handle.exited()).await {
        Ok(exit) => exit,
        Err(_) => handle.stop().await,
    };
    send(ProcEvent::Exited(exit));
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

    fn fail(&mut self, id: &TunnelId, class: FailureClass) {
        if let Some(s) = self.sessions.get_mut(id)
            && s.step != Step::Failed
        {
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

    async fn command(&mut self, cmd: Cmd) {
        match cmd {
            Cmd::Start(id, spec, tun) => self.start(id, *spec, tun).await,
            Cmd::Stop(id) => self.teardown(&id),
            Cmd::Hold(id) => self.hold(&id),
            Cmd::Answer(id, values) => self.answer(&id, values).await,
            Cmd::Drain(tx) => {
                self.draining = true;
                let done = self.procs.drain();
                tokio::spawn(async move {
                    done.await;
                    let _ = tx.send(());
                });
            }
        }
    }

    async fn start(&mut self, id: TunnelId, spec: ConnectSpec, tun: String) {
        if let Some(s) = self.sessions.get_mut(&id)
            && s.step == Step::Respawn
        {
            // The fresh openvpn is on its way; it goes on from its hold.
            s.release = true;
            return;
        }
        if let Some(s) = self.sessions.get_mut(&id)
            && s.proc.is_some()
            && s.step != Step::Failed
        {
            // Reconnect: the same openvpn, released from its hold (B14).
            s.step = Step::Connecting;
            s.release = true;
            s.auth_failed = None;
            self.release(&id).await;
            return;
        }
        self.teardown(&id);
        let Some(openvpn) = spec.openvpn else {
            tracing::warn!(tunnel = %id.0, "OpenVPN Tunnel without [openvpn] settings");
            self.report(&id, EngineEvent::Failed(FailureClass::Unclassified));
            return;
        };
        let client_cert = openvpn.client_cert;
        self.sessions.insert(
            id.clone(),
            Session {
                openvpn,
                tun,
                generation: self.generation,
                step: Step::Connecting,
                need: None,
                proc: None,
                release: true,
                push: Vec::new(),
                auth_failed: None,
            },
        );
        self.generation += 1;
        if client_cert {
            // openvpn reads its config before management opens: cert and key
            // must be in hand before it starts.
            let s = self.sessions.get_mut(&id).expect("inserted");
            s.step = Step::Cert;
            s.need = Some(Need::Cert);
            self.report(&id, EngineEvent::Prompt(certificate_prompt()));
        } else {
            self.launch(&id, None).await;
        }
    }

    /// Spawn openvpn with its config down the pipe.
    async fn launch(&mut self, id: &TunnelId, cert: Option<(&str, &str)>) {
        let sock = self.config.sock_path(id);
        let s = self.sessions.get_mut(id).expect("session");
        let text = config_text(&s.openvpn, cert);
        let listener = prepare_dir(&self.config.sock_dir).and_then(|()| {
            let _ = std::fs::remove_file(&sock);
            let l = UnixListener::bind(&sock)?;
            std::fs::set_permissions(&sock, std::fs::Permissions::from_mode(0o600))?;
            Ok(l)
        });
        let listener = match listener {
            Ok(l) => l,
            Err(e) => {
                tracing::warn!(tunnel = %id.0, error = %e, "openvpn management socket");
                return self.fail(id, FailureClass::Unclassified);
            }
        };
        let (reader, writer) = match std::io::pipe() {
            Ok(p) => p,
            Err(e) => {
                tracing::warn!(tunnel = %id.0, error = %e, "openvpn config pipe");
                let _ = std::fs::remove_file(&sock);
                return self.fail(id, FailureClass::Unclassified);
            }
        };
        let secrets = self.secrets.clone();
        let rid = id.clone();
        let redactor: Redact = Arc::new(move |line: &str| redact(&secrets, &rid, line));
        let mut spawn = Spawn::new(args(&self.config, &s.tun, &sock), redactor);
        spawn.fds = vec![(OwnedFd::from(reader), CONFIG_FD)];
        let running = match self.spawner.spawn(Engine::Openvpn2, spawn) {
            Ok(r) => r,
            Err(e) => {
                tracing::warn!(tunnel = %id.0, error = %e, "openvpn start failed");
                let _ = std::fs::remove_file(&sock);
                return self.fail(id, FailureClass::Unclassified);
            }
        };
        self.procs.track(&running.handle);
        // Own task: a Profile can outgrow the pipe buffer, and openvpn reads
        // the config only once it runs.
        tokio::task::spawn_blocking(move || {
            let mut writer = writer;
            let _ = std::io::Write::write_all(&mut writer, text.as_bytes());
        });
        let handle = running.handle;
        s.proc = Some(Proc {
            handle: handle.clone(),
            mgmt: None,
            held: false,
        });
        s.step = Step::Connecting;
        tokio::spawn(pump(
            listener,
            sock,
            handle,
            self.config.mgmt_wait,
            id.clone(),
            s.generation,
            self.proc_tx.clone(),
        ));
    }

    /// Ends the session: openvpn stopped, secrets dropped.
    fn teardown(&mut self, id: &TunnelId) {
        let Some(s) = self.sessions.remove(id) else {
            return;
        };
        lock(&self.secrets).remove(id);
        if let Some(p) = s.proc {
            p.handle.request_stop();
        }
    }

    fn hold(&mut self, id: &TunnelId) {
        match self.sessions.get_mut(id) {
            // The fresh openvpn waits in its hold for the next start.
            Some(s) if s.step == Step::Respawn => s.release = false,
            Some(s) if s.proc.is_some() => {
                s.step = Step::Held;
                s.release = false;
                s.need = None;
            }
            // Nothing to keep: hold = stop.
            Some(_) => self.teardown(id),
            None => {}
        }
    }

    async fn send(&mut self, id: &TunnelId, line: &str) -> bool {
        let Some(mgmt) = self
            .sessions
            .get_mut(id)
            .and_then(|s| s.proc.as_mut())
            .and_then(|p| p.mgmt.as_mut())
        else {
            return false;
        };
        mgmt.write_all(line.as_bytes()).await.is_ok()
    }

    /// `hold release` once a start waits and openvpn holds.
    async fn release(&mut self, id: &TunnelId) {
        let ready = self.sessions.get(id).is_some_and(|s| {
            s.release && s.proc.as_ref().is_some_and(|p| p.held && p.mgmt.is_some())
        });
        if ready && self.send(id, "hold release\n").await {
            let s = self.sessions.get_mut(id).expect("session");
            s.release = false;
            if let Some(p) = s.proc.as_mut() {
                p.held = false;
            }
        }
    }

    async fn answer(&mut self, id: &TunnelId, mut values: AnswerValues) {
        let Some(need) = self.sessions.get_mut(id).and_then(|s| s.need.take()) else {
            tracing::debug!(tunnel = %id.0, "answer with no openvpn prompt open");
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
                self.launch(id, Some((&cert, &key))).await;
            }
            Need::Auth => {
                let (Some(user), Some(password)) = (take("username"), take("password")) else {
                    return self.fail(id, FailureClass::Unclassified);
                };
                let (Some(qu), Some(qp)) = (quote(&user), quote(&password)) else {
                    tracing::warn!(tunnel = %id.0, "credential holds a line break; openvpn cannot take it");
                    return self.fail(id, FailureClass::Unclassified);
                };
                // openvpn echoes the username command at verb 3.
                for v in [&*user, &*qu, &*password, &*qp] {
                    self.keep_secret(id, v);
                }
                let mut cmd = Zeroizing::new(String::new());
                for (what, q) in [("username", &qu), ("password", &qp)] {
                    cmd.push_str(what);
                    cmd.push_str(" \"Auth\" ");
                    cmd.push_str(q);
                    cmd.push('\n');
                }
                if !self.send(id, &cmd).await {
                    return self.fail(id, FailureClass::Unclassified);
                }
                let s = self.sessions.get_mut(id).expect("session");
                if s.step == Step::Reauth {
                    s.step = Step::Up;
                    self.report(id, EngineEvent::Resumed);
                }
            }
            Need::Key => {
                let Some(qp) = take("passphrase").and_then(|p| {
                    self.keep_secret(id, &p);
                    quote(&p)
                }) else {
                    return self.fail(id, FailureClass::Unclassified);
                };
                let mut cmd = Zeroizing::new(String::from("password \"Private Key\" "));
                cmd.push_str(&qp);
                cmd.push('\n');
                if !self.send(id, &cmd).await {
                    self.fail(id, FailureClass::Unclassified);
                }
            }
        }
    }

    async fn proc_event(&mut self, ev: FromProc) {
        let id = ev.id;
        let Some(s) = self.sessions.get_mut(&id) else {
            return;
        };
        if s.generation != ev.generation {
            return;
        }
        match ev.event {
            ProcEvent::Connected(w) => {
                if let Some(p) = s.proc.as_mut() {
                    p.mgmt = Some(w);
                }
                self.send(&id, "state on\nlog on\n").await;
                self.release(&id).await;
            }
            ProcEvent::Line(line) => self.line(&id, &line).await,
            ProcEvent::NoMgmt(exit) => {
                s.proc = None;
                tracing::warn!(tunnel = %id.0, code = ?exit.code, signal = ?exit.signal, "openvpn never reached its management socket");
                self.fail(&id, FailureClass::Unclassified);
            }
            ProcEvent::Exited(exit) => {
                s.proc = None;
                if s.step == Step::Failed {
                    return;
                }
                if let Some(reason) = s.auth_failed.take() {
                    // Rejected, then gone before its EXITING line.
                    let class = classify_exit("auth-failure", Some(&reason));
                    return self.fail(&id, class);
                }
                tracing::warn!(tunnel = %id.0, code = ?exit.code, signal = ?exit.signal, "openvpn exited");
                s.step = Step::Failed;
                let _ = self.reports.send(Report::Crashed {
                    engine: Engine::Openvpn2,
                    tunnels: vec![id],
                });
            }
            ProcEvent::Replaced => {
                s.proc = None;
                if s.step != Step::Respawn || self.draining {
                    return;
                }
                if s.openvpn.client_cert {
                    s.step = Step::Cert;
                    s.need = Some(Need::Cert);
                    self.report(&id, EngineEvent::Prompt(certificate_prompt()));
                } else {
                    self.launch(&id, None).await;
                }
            }
        }
    }

    /// B46: openvpn would close its tun and reopen it as nobody, which
    /// macOS refuses. Stop it; once it is gone a fresh openvpn opens the
    /// same tun as root. What was applied went with the old tun (TunReset).
    /// Linux would keep CAP_NET_ADMIN and reopen `tkN`; one path for both.
    fn respawn(&mut self, id: &TunnelId) {
        let generation = self.generation;
        self.generation += 1;
        let s = self.sessions.get_mut(id).expect("session");
        let Some(p) = s.proc.as_mut() else {
            return;
        };
        tracing::info!(tunnel = %id.0, "pushed options changed on restart; starting a fresh openvpn");
        // Lines and the exit of the old openvpn carry the old generation:
        // dropped from here on (its `>FATAL` included).
        s.generation = generation;
        s.step = Step::Respawn;
        s.need = None;
        s.push.clear();
        s.auth_failed = None;
        s.release = true;
        p.mgmt = None;
        p.held = false;
        let handle = p.handle.clone();
        handle.request_stop();
        let tx = self.proc_tx.clone();
        let rid = id.clone();
        tokio::spawn(async move {
            handle.exited().await;
            let _ = tx.send(FromProc {
                id: rid,
                generation,
                event: ProcEvent::Replaced,
            });
        });
        self.report(id, EngineEvent::TunReset);
    }

    async fn line(&mut self, id: &TunnelId, line: &str) {
        let s = self.sessions.get_mut(id).expect("session");
        if line.starts_with(">HOLD:") {
            if let Some(p) = s.proc.as_mut() {
                p.held = true;
            }
            s.push.clear();
            self.release(id).await;
        } else if let Some(rest) = line.strip_prefix(">PASSWORD:") {
            self.password(id, rest);
        } else if let Some(rest) = line.strip_prefix(">STATE:") {
            if let Some(state) = parse_state(rest) {
                self.state(id, state);
            }
        } else if let Some(rest) = line.strip_prefix(">LOG:") {
            let msg = rest.splitn(3, ',').nth(2).unwrap_or_default();
            if msg.starts_with(TUN_REOPEN) && s.step == Step::Connecting {
                return self.respawn(id);
            }
            if let Some(opts) = push_options(msg) {
                s.push.extend(opts);
            }
        } else if let Some(rest) = line.strip_prefix(">INFO:") {
            if rest.starts_with("WEB_AUTH:") || rest.starts_with("OPEN_URL:") {
                tracing::warn!(tunnel = %id.0, "Gateway asks for web authentication; no Client hosts it");
                self.fail(id, FailureClass::UnsupportedInput);
            }
        } else if line.starts_with(">FATAL:") {
            let msg = redact(&self.secrets, id, line);
            tracing::warn!(tunnel = %id.0, %msg, "openvpn fatal");
            self.fail(id, FailureClass::Unclassified);
        } else if line.starts_with("ERROR:") {
            let msg = redact(&self.secrets, id, line);
            tracing::debug!(tunnel = %id.0, %msg, "openvpn management error");
        }
    }

    fn password(&mut self, id: &TunnelId, rest: &str) {
        if let Some(token) = rest.strip_prefix("Auth-Token:") {
            return self.keep_secret(id, token);
        }
        let s = self.sessions.get_mut(id).expect("session");
        if let Some(reason) = rest.strip_prefix("Verification Failed: ") {
            // Sent on every AUTH_FAILED, token expiry included: the restart
            // line decides (B15).
            s.auth_failed = Some(reason.to_owned());
        } else if rest.starts_with("Need 'Auth' username/password") && !rest.contains(" SC:") {
            let reauth = s.step == Step::Up;
            if reauth || s.step != Step::Reauth {
                s.step = if reauth {
                    Step::Reauth
                } else {
                    Step::Connecting
                };
            }
            s.need = Some(Need::Auth);
            if reauth {
                self.report(id, EngineEvent::Reauth);
            }
            self.report(id, EngineEvent::Prompt(password_prompt()));
        } else if rest.starts_with("Need 'Private Key' password") {
            s.need = Some(Need::Key);
            self.report(id, EngineEvent::Prompt(passphrase_prompt()));
        } else if rest.starts_with("Need ") {
            tracing::warn!(tunnel = %id.0, "openvpn asks for input no Client can give");
            self.fail(id, FailureClass::UnsupportedInput);
        }
    }

    fn state(&mut self, id: &TunnelId, state: State) {
        let s = self.sessions.get_mut(id).expect("session");
        match state.name.as_str() {
            "CONNECTED" if s.step == Step::Connecting => {
                let pushed = pushed(&s.push, &state);
                s.step = Step::Up;
                s.need = None;
                self.report(id, EngineEvent::Configured(pushed));
            }
            "RECONNECTING" if !matches!(s.step, Step::Failed | Step::Held) => {
                s.push.clear();
                s.auth_failed = None;
                match classify_restart(&state.detail) {
                    FailureClass::Transport => {
                        tracing::info!(tunnel = %id.0, reason = %state.detail, "openvpn restarting");
                        s.step = Step::Held;
                        s.need = None;
                        self.report(id, EngineEvent::Failed(FailureClass::Transport));
                    }
                    class => self.fail(id, class),
                }
            }
            "EXITING" if s.step != Step::Failed => {
                let class = classify_exit(&state.detail, s.auth_failed.as_deref());
                s.auth_failed = None;
                self.fail(id, class);
            }
            _ => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn opts(list: &[&str]) -> Vec<String> {
        list.iter().map(|s| (*s).to_owned()).collect()
    }

    fn connected(remote: &str) -> State {
        parse_state(&format!(
            "1700000000,CONNECTED,SUCCESS,10.8.0.2,{remote},1194,192.168.1.2,51234"
        ))
        .unwrap()
    }

    fn n(s: &str) -> IpNet {
        s.parse().unwrap()
    }

    #[test]
    fn push_reply_parts() {
        let a = push_options("PUSH: Received control message: 'PUSH_REPLY,route 10.1.0.0 255.255.0.0,topology subnet,push-continuation 2'").unwrap();
        assert_eq!(a, ["route 10.1.0.0 255.255.0.0", "topology subnet"]);
        assert!(push_options("PUSH: Received control message: 'AUTH_FAILED'").is_none());
        assert!(push_options("TLS: Initial packet").is_none());
    }

    #[test]
    fn pushed_subnet_routes_dns() {
        let o = opts(&[
            "topology subnet",
            "ifconfig 10.8.0.2 255.255.255.0",
            "ifconfig-ipv6 fd00::2/64 fd00::1",
            "route 10.1.0.0 255.255.0.0",
            "route 172.16.5.5",
            "route 192.0.2.1 255.255.255.255 net_gateway",
            "route-ipv6 fd10::/48",
            "route-ipv6 fd20::/48 net_gateway",
            "dhcp-option DNS 10.8.0.1",
            "dhcp-option DOMAIN Corp.Example.",
            "dhcp-option DOMAIN-SEARCH lab.example",
            "route-gateway 10.8.0.1",
        ]);
        let p = pushed(&o, &connected("203.0.113.9"));
        assert_eq!(p.addresses, [n("10.8.0.2/24"), n("fd00::2/64")]);
        assert_eq!(
            p.routes,
            [n("10.1.0.0/16"), n("172.16.5.5/32"), n("fd10::/48")]
        );
        assert_eq!(p.dns_servers, ["10.8.0.1".parse::<IpAddr>().unwrap()]);
        assert_eq!(p.dns_domains, ["corp.example", "lab.example"]);
        assert_eq!(p.gateway_addr, Some("203.0.113.9".parse().unwrap()));
        assert_eq!(p.gateway.as_deref(), Some("203.0.113.9"));
        assert_eq!(p.selectors, None);
    }

    #[test]
    fn pushed_net30_redirect_and_dns_option() {
        let o = opts(&[
            "ifconfig 10.8.0.6 10.8.0.5",
            "redirect-gateway def1 bypass-dhcp ipv6",
            "dhcp-option DNS 10.8.0.1",
            "dns server 0 address 10.9.0.53:53 [fd00::53]:853",
            "dns server 0 resolve-domains a.example",
            "dns search-domains b.example",
        ]);
        let p = pushed(&o, &connected("198.51.100.7"));
        assert_eq!(p.addresses, [n("10.8.0.6/30")]);
        assert_eq!(p.routes, [n("0.0.0.0/0"), n("::/0")]);
        // A pushed dns server wins over dhcp-option DNS, as in openvpn.
        assert_eq!(
            p.dns_servers,
            [
                "10.9.0.53".parse::<IpAddr>().unwrap(),
                "fd00::53".parse().unwrap()
            ]
        );
        assert_eq!(p.dns_domains, ["a.example", "b.example"]);

        let p = pushed(
            &opts(&["redirect-gateway !ipv4 ipv6"]),
            &connected("198.51.100.7"),
        );
        assert_eq!(p.routes, [n("::/0")]);
        // No pushed ifconfig: the CONNECTED tun address.
        assert_eq!(p.addresses, [n("10.8.0.2/32")]);
    }

    #[test]
    fn state_lines() {
        let s = parse_state("1700000000,RECONNECTING,ping-restart,,,,,").unwrap();
        assert_eq!(
            (s.name.as_str(), s.detail.as_str()),
            ("RECONNECTING", "ping-restart")
        );
        assert_eq!(s.remote, None);
        let s = parse_state("1,CONNECTED,SUCCESS,10.8.0.2,203.0.113.9,1194,,,fd00::2").unwrap();
        assert_eq!(s.tun6, Some("fd00::2".parse().unwrap()));
    }

    /// V3/V4, B15: only a final rejection is auth_failed.
    #[test]
    fn classification() {
        use FailureClass::*;
        for d in [
            "ping-restart",
            "tls-error",
            "connection-failed",
            "auth-failure (auth-token)",
            "auth-temp-failure (server temporary reject)",
            "SIGUSR1",
        ] {
            assert_eq!(classify_restart(d), Transport, "{d}");
        }
        assert_eq!(classify_restart("private-key-password-failure"), Auth);
        assert_eq!(
            classify_restart("Offending option received from server"),
            Unclassified
        );
        assert_eq!(classify_restart("process-push-msg-failed"), Unclassified);
        assert_eq!(classify_exit("auth-failure", Some("'Auth'")), Auth);
        assert_eq!(classify_exit("auth-failure", None), Auth);
        assert_eq!(
            classify_exit(
                "auth-failure",
                Some("'Auth' ['CRV1:R,E:abc:dXNlcg==:Enter PIN']")
            ),
            UnsupportedInput
        );
        assert_eq!(classify_exit("tun-stop", None), Unclassified);
    }

    #[test]
    fn quoting() {
        assert_eq!(quote("plain").unwrap().as_str(), "\"plain\"");
        assert_eq!(quote(r#"a"b\c d"#).unwrap().as_str(), r#""a\"b\\c d""#);
        assert!(quote("a\nb").is_none());
        assert!(quote("a\rb").is_none());
        assert!(quote("a\0b").is_none());
    }

    /// A Client's cert or key cannot close its inline block (root exec via
    /// a smuggled up directive otherwise).
    #[test]
    fn pem_only() {
        let pem = "-----BEGIN CERTIFICATE-----\nMIIBfakeAAA+/=\n-----END CERTIFICATE-----\n";
        assert!(is_pem(pem));
        assert!(is_pem(
            "-----BEGIN RSA PRIVATE KEY-----\nProc-Type: 4,ENCRYPTED\nDEK-Info: AES-128-CBC,00FF\n\nMIIB\n-----END RSA PRIVATE KEY-----"
        ));
        assert!(!is_pem(
            "-----BEGIN CERTIFICATE-----\nMIIB\n</cert>\nup /bin/sh\n-----END CERTIFICATE-----"
        ));
        assert!(!is_pem("no pem here"));
        let o = Openvpn {
            config: "client\nremote vpn.example.com".into(),
            remotes: Vec::new(),
            client_cert: true,
        };
        let t = config_text(
            &o,
            Some((
                pem,
                "-----BEGIN PRIVATE KEY-----\nAAA\n-----END PRIVATE KEY-----",
            )),
        );
        assert!(
            t.starts_with("client\nremote vpn.example.com\n<cert>\n-----BEGIN CERTIFICATE-----")
        );
        assert!(t.ends_with("-----END PRIVATE KEY-----\n</key>\n"));
    }

    /// V2 + V5: side effects off, nothing secret in argv.
    #[test]
    fn argv() {
        let c = Config {
            sock_dir: "/var/run/tunnelkeeper/openvpn".into(),
            user: "nobody".into(),
            group: "nogroup".into(),
            mgmt_wait: MGMT_WAIT,
        };
        let sock = c.sock_path(&TunnelId::new(3, 7));
        assert_eq!(sock, Path::new("/var/run/tunnelkeeper/openvpn/t3-7.sock"));
        let strings = |tun: &str| -> Vec<String> {
            args(&c, tun, &sock)
                .into_iter()
                .map(|s| s.into_string().unwrap())
                .collect()
        };
        let a = strings("utun4");
        let has = |w: &[&str]| a.windows(w.len()).any(|x| x == w);
        assert_eq!(&a[..2], ["--config", "/dev/fd/3"]);
        for w in [
            &["--route-noexec"][..],
            &["--ifconfig-noexec"],
            &["--dns-updown", "disable"],
            &["--disable-dco"],
            &["--persist-tun"],
            &["--verb", "3"],
            &["--auth-retry", "none"],
            &[
                "--management",
                "/var/run/tunnelkeeper/openvpn/t3-7.sock",
                "unix",
            ],
            &["--management-client"],
            &["--management-hold"],
            &["--management-query-passwords"],
            &["--dev", "tun", "--dev-node", "utun4"],
            &["--user", "nobody", "--group", "nogroup"],
        ] {
            assert!(has(w), "{w:?} missing: {a:?}");
        }
        let a = strings("tk0");
        assert!(
            a.windows(4)
                .any(|x| x == ["--dev", "tk0", "--dev-type", "tun"])
        );
    }

    #[test]
    fn redactor() {
        let set: SecretSet = Arc::default();
        let id = TunnelId::new(1, 1);
        lock(&set)
            .entry(id.clone())
            .or_default()
            .push(Zeroizing::new("hunter2".into()));
        assert_eq!(
            redact(&set, &id, "MANAGEMENT: CMD 'x hunter2'"),
            "MANAGEMENT: CMD 'x <redacted>'"
        );
        assert_eq!(redact(&set, &TunnelId::new(1, 2), "hunter2"), "hunter2");
    }
}
