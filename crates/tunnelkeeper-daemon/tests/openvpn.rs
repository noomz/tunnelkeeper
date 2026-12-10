//! T24: the openvpn2 adapter against a scripted management client, with
//! /bin/sleep standing in for openvpn. Tests per §V: V2/V5
//! `openvpn_flags_and_config` (argv + config pipe; L1 → T28), V3 + B15
//! `auth_failure_exit_race` / `auth_token_expiry_retries`, V34
//! `engine_crash_cleanup` (openvpn half), V6 answers only on the management
//! socket; B14 `reconnect_holds_process` runs the real driver + adapter
//! through a transport failure (V23: one openvpn, held, released).
#![forbid(unsafe_code)]

mod common;

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::io::Read;
use std::os::unix::fs::PermissionsExt;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use common::spec;
use tempfile::TempDir;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::UnixStream;
use tokio::net::unix::{OwnedReadHalf, OwnedWriteHalf};
use tokio::sync::mpsc;
use tunnelkeeper_api::wire::{
    AnswerValues, DaemonMsg, Engine, Event, PromptKind, TunnelId, TunnelInfo, TunnelState,
};
use tunnelkeeper_daemon::charon::{self, Charon};
use tunnelkeeper_daemon::engine::EngineSet;
use tunnelkeeper_daemon::engine::{EngineEvent, FailureClass, Report};
use tunnelkeeper_daemon::hub::Hub;
use tunnelkeeper_daemon::journal::Journal;
use tunnelkeeper_daemon::launcher::{Running, Spawn, Spawner, Verified};
use tunnelkeeper_daemon::openvpn::{Config, Openvpn2};
use tunnelkeeper_daemon::tunnel::ConnectSpec;
use tunnelkeeper_daemon::tunnels::Tunnels;
use tunnelkeeper_platform::fake::FakePlatform;
use tunnelkeeper_profile::Openvpn;

const PASSWORD: &str = "hunter2-password";
const CONFIG: &str = "client\nremote vpn.example.com 1194\n<ca>\n-----BEGIN CERTIFICATE-----\nMIIBfake\n-----END CERTIFICATE-----\n</ca>";
const CERT: &str =
    "-----BEGIN CERTIFICATE-----\nMIIBcertSECRETcertSECRETcert\n-----END CERTIFICATE-----\n";
const KEY: &str =
    "-----BEGIN PRIVATE KEY-----\nMIIEkeySECRETkeySECRETkeySECRET\n-----END PRIVATE KEY-----\n";

/// One openvpn the adapter started: argv, the config it piped, its pid and
/// the management connection the fake dialed.
struct Started {
    args: Vec<String>,
    config: Arc<Mutex<Option<String>>>,
    pid: u32,
    /// Earlier openvpns still alive when this one started.
    earlier_alive: usize,
}

#[derive(Default)]
struct Seen {
    started: Vec<Started>,
    /// Management connections, in start order.
    mgmt: Option<mpsc::UnboundedSender<UnixStream>>,
    /// Do not dial in (management never reached).
    mute: bool,
    /// Ignore SIGTERM, short grace: stopping takes until the SIGKILL.
    stubborn: bool,
}

struct FakeOpenvpn(Arc<Mutex<Seen>>);

impl Spawner for FakeOpenvpn {
    fn spawn(&self, engine: Engine, mut spawn: Spawn) -> Result<Running, String> {
        assert_eq!(engine, Engine::Openvpn2);
        let args: Vec<String> = spawn
            .args
            .iter()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();
        let config = Arc::new(Mutex::new(None));
        let (fd, n) = spawn.fds.pop().expect("config pipe");
        assert_eq!(n, 3);
        let slot = config.clone();
        std::thread::spawn(move || {
            let mut text = String::new();
            std::fs::File::from(fd).read_to_string(&mut text).unwrap();
            *slot.lock().unwrap() = Some(text);
        });
        let sock = args[args.iter().position(|a| a == "--management").unwrap() + 1].clone();
        let (mute, stubborn, tx, earlier_alive) = {
            let seen = self.0.lock().unwrap();
            let alive = seen.started.iter().filter(|s| alive(s.pid)).count();
            (seen.mute, seen.stubborn, seen.mgmt.clone(), alive)
        };
        if !mute {
            tokio::spawn(async move {
                for _ in 0..200 {
                    if let Ok(s) = UnixStream::connect(&sock).await {
                        let _ = tx.expect("mgmt channel").send(s);
                        return;
                    }
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
                panic!("no management socket at {sock}");
            });
        }
        let program = if stubborn {
            spawn.grace = Duration::from_millis(1500);
            spawn.args = ["-c", "trap '' TERM; exec /bin/sleep 600"]
                .map(OsString::from)
                .to_vec();
            "/bin/sh"
        } else {
            spawn.args = vec![OsString::from("600")];
            "/bin/sleep"
        };
        let running = Verified::unchecked(Engine::Openvpn2, program)
            .spawn(spawn)
            .map_err(|e| e.to_string())?;
        self.0.lock().unwrap().started.push(Started {
            args,
            config,
            pid: running.pid,
            earlier_alive,
        });
        Ok(running)
    }
}

fn alive(pid: u32) -> bool {
    nix::sys::signal::kill(nix::unistd::Pid::from_raw(pid as i32), None).is_ok()
}

/// The test's side of one openvpn's management connection.
struct Mgmt {
    lines: tokio::io::Lines<BufReader<OwnedReadHalf>>,
    w: OwnedWriteHalf,
}

impl Mgmt {
    async fn send(&mut self, lines: &[&str]) {
        for l in lines {
            self.w
                .write_all(format!("{l}\r\n").as_bytes())
                .await
                .unwrap();
        }
    }

    /// The next command the adapter sent.
    async fn cmd(&mut self) -> String {
        tokio::time::timeout(Duration::from_secs(10), self.lines.next_line())
            .await
            .expect("command in time")
            .unwrap()
            .expect("connection open")
    }

    async fn expect(&mut self, want: &[&str]) {
        for w in want {
            assert_eq!(self.cmd().await, *w);
        }
    }
}

struct T {
    ovpn: Openvpn2,
    reports: mpsc::UnboundedReceiver<Report>,
    seen: Arc<Mutex<Seen>>,
    mgmt_rx: mpsc::UnboundedReceiver<UnixStream>,
    dir: TempDir,
}

fn values(pairs: &[(&str, &str)]) -> AnswerValues {
    AnswerValues(
        pairs
            .iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect::<BTreeMap<_, _>>(),
    )
}

fn ovpn_spec(profile: &str, client_cert: bool) -> ConnectSpec {
    let mut s = spec(profile, None, &[]);
    s.openvpn = Some(Openvpn {
        config: CONFIG.into(),
        remotes: Vec::new(),
        client_cert,
    });
    s
}

fn config(dir: &std::path::Path) -> Config {
    Config {
        sock_dir: dir.join("openvpn"),
        user: "nobody".into(),
        group: "nobody".into(),
        mgmt_wait: Duration::from_millis(500),
    }
}

impl T {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let (mgmt_tx, mgmt_rx) = mpsc::unbounded_channel();
        let seen = Arc::new(Mutex::new(Seen {
            mgmt: Some(mgmt_tx),
            ..Seen::default()
        }));
        let (tx, reports) = mpsc::unbounded_channel();
        let ovpn = Openvpn2::spawn(Arc::new(FakeOpenvpn(seen.clone())), config(dir.path()), tx);
        Self {
            ovpn,
            reports,
            seen,
            mgmt_rx,
            dir,
        }
    }

    async fn next(&mut self) -> Report {
        tokio::time::timeout(Duration::from_secs(10), self.reports.recv())
            .await
            .expect("report in time")
            .expect("adapter alive")
    }

    async fn quiet(&mut self) {
        let r = tokio::time::timeout(Duration::from_millis(300), self.reports.recv()).await;
        assert!(r.is_err(), "unexpected report {r:?}");
    }

    async fn event(&mut self, id: &TunnelId) -> EngineEvent {
        match self.next().await {
            Report::Tunnel { id: got, event } if &got == id => event,
            other => panic!("expected an event for {id:?}, got {other:?}"),
        }
    }

    /// The management connection of the next openvpn, past its greeting
    /// and first hold: `state on`, `log on`, `hold release` seen.
    async fn attach(&mut self) -> Mgmt {
        let s = tokio::time::timeout(Duration::from_secs(10), self.mgmt_rx.recv())
            .await
            .expect("openvpn dialed in")
            .unwrap();
        let (r, w) = s.into_split();
        let mut m = Mgmt {
            lines: BufReader::new(r).lines(),
            w,
        };
        m.send(&[
            ">INFO:OpenVPN Management Interface Version 5 -- type 'help' for more info",
            ">HOLD:Waiting for hold release:0",
        ])
        .await;
        m.expect(&["state on", "log on", "hold release"]).await;
        m
    }

    fn started(&self) -> usize {
        self.seen.lock().unwrap().started.len()
    }

    async fn config_text(&self, n: usize) -> String {
        let slot = self.seen.lock().unwrap().started[n].config.clone();
        for _ in 0..500 {
            if let Some(t) = slot.lock().unwrap().clone() {
                return t;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        panic!("config never piped");
    }

    fn alive(&self, n: usize) -> bool {
        alive(self.seen.lock().unwrap().started[n].pid)
    }

    fn kill(&self, n: usize) {
        let pid = self.seen.lock().unwrap().started[n].pid;
        nix::sys::signal::kill(
            nix::unistd::Pid::from_raw(pid as i32),
            nix::sys::signal::Signal::SIGKILL,
        )
        .unwrap();
    }

    /// Start, attach, answer the credentials prompt; returns the connection.
    async fn connect(&mut self, id: &TunnelId) -> Mgmt {
        self.ovpn.start(id, &ovpn_spec("a", false), "tk0");
        let mut m = self.attach().await;
        m.send(&[">PASSWORD:Need 'Auth' username/password"]).await;
        let EngineEvent::Prompt(p) = self.event(id).await else {
            panic!("credentials prompt");
        };
        assert_eq!(p.kind, PromptKind::Password);
        self.ovpn
            .answer(id, values(&[("username", "alice"), ("password", PASSWORD)]));
        m.expect(&[
            "username \"Auth\" \"alice\"",
            &format!("password \"Auth\" \"{PASSWORD}\""),
        ])
        .await;
        m
    }

    /// Push + CONNECTED: the Tunnel is up.
    async fn up(&mut self, id: &TunnelId, m: &mut Mgmt) {
        m.send(&[
            ">LOG:1700000000,,PUSH: Received control message: 'PUSH_REPLY,route 10.1.0.0 255.255.0.0,topology subnet,push-continuation 2'",
            ">LOG:1700000000,,PUSH: Received control message: 'PUSH_REPLY,ifconfig 10.8.0.2 255.255.255.0,dhcp-option DNS 10.8.0.1,dhcp-option DOMAIN corp.example,push-continuation 1'",
            ">STATE:1700000001,CONNECTED,SUCCESS,10.8.0.2,203.0.113.9,1194,192.168.1.2,51234",
        ])
        .await;
        let EngineEvent::Configured(p) = self.event(id).await else {
            panic!("configured");
        };
        let n = |s: &str| s.parse::<ipnet::IpNet>().unwrap();
        assert_eq!(p.addresses, [n("10.8.0.2/24")]);
        assert_eq!(p.routes, [n("10.1.0.0/16")]);
        assert_eq!(
            p.dns_servers,
            ["10.8.0.1".parse::<std::net::IpAddr>().unwrap()]
        );
        assert_eq!(p.dns_domains, ["corp.example"]);
        assert_eq!(p.gateway_addr, Some("203.0.113.9".parse().unwrap()));
    }
}

/// V2 + V5: Engine side effects off in argv; the config reaches openvpn
/// only through the pipe; the management socket lives in a 0700 dir.
#[tokio::test]
async fn openvpn_flags_and_config() {
    let mut t = T::new();
    let id = TunnelId::new(1, 1);
    t.ovpn.start(&id, &ovpn_spec("a", false), "utun5");
    let _m = t.attach().await;
    let args = t.seen.lock().unwrap().started[0].args.clone();
    let has = |w: &[&str]| args.windows(w.len()).any(|x| x == w);
    for w in [
        &["--config", "/dev/fd/3"][..],
        &["--route-noexec"],
        &["--ifconfig-noexec"],
        &["--dns-updown", "disable"],
        &["--disable-dco"],
        &["--dev", "tun", "--dev-node", "utun5"],
    ] {
        assert!(has(w), "{w:?} missing: {args:?}");
    }
    assert_eq!(t.config_text(0).await, format!("{CONFIG}\n"));
    let dir = t.dir.path().join("openvpn");
    let mode = std::fs::metadata(&dir).unwrap().permissions().mode();
    assert_eq!(mode & 0o777, 0o700);
    // The socket is gone once openvpn dialed in.
    assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 0);
}

/// Answers go to openvpn quoted: a quote or backslash cannot split the
/// command (V6: they appear nowhere else).
#[tokio::test]
async fn password_quoted_on_management() {
    let mut t = T::new();
    let id = TunnelId::new(1, 1);
    t.ovpn.start(&id, &ovpn_spec("a", false), "tk0");
    let mut m = t.attach().await;
    m.send(&[">PASSWORD:Need 'Auth' username/password"]).await;
    assert!(matches!(t.event(&id).await, EngineEvent::Prompt(_)));
    t.ovpn.answer(
        &id,
        values(&[("username", "bo\"b"), ("password", r"p\w d")]),
    );
    m.expect(&[r#"username "Auth" "bo\"b""#, r#"password "Auth" "p\\w d""#])
        .await;
    // A line break cannot be sent: the Tunnel fails, nothing is written.
    m.send(&[">PASSWORD:Need 'Auth' username/password"]).await;
    assert!(matches!(t.event(&id).await, EngineEvent::Prompt(_)));
    t.ovpn.answer(
        &id,
        values(&[("username", "bob"), ("password", "a\nhold release")]),
    );
    assert_eq!(
        t.event(&id).await,
        EngineEvent::Failed(FailureClass::Unclassified)
    );
}

#[tokio::test]
async fn configured_from_push() {
    let mut t = T::new();
    let id = TunnelId::new(1, 1);
    let mut m = t.connect(&id).await;
    t.up(&id, &mut m).await;
    t.quiet().await;
}

/// V3, B15: a rejected password ends the attempt as auth_failed, also when
/// openvpn (exit code 0) is gone before the adapter reads its last lines.
#[tokio::test]
async fn auth_failure_exit_race() {
    let mut t = T::new();
    let id = TunnelId::new(1, 1);
    let mut m = t.connect(&id).await;
    m.send(&[
        ">PASSWORD:Verification Failed: 'Auth'",
        ">STATE:1700000002,EXITING,auth-failure,,,,,",
    ])
    .await;
    drop(m);
    t.kill(0);
    assert_eq!(t.event(&id).await, EngineEvent::Failed(FailureClass::Auth));
    t.quiet().await;

    // Rejected, then gone before the EXITING line: still auth_failed.
    let id = TunnelId::new(1, 2);
    let mut m = t.connect(&id).await;
    m.send(&[">PASSWORD:Verification Failed: 'Auth'"]).await;
    drop(m);
    t.kill(1);
    assert_eq!(t.event(&id).await, EngineEvent::Failed(FailureClass::Auth));
    t.quiet().await;

    // A dynamic challenge (CRV1) no Client can answer.
    let id = TunnelId::new(1, 3);
    let mut m = t.connect(&id).await;
    m.send(&[
        ">PASSWORD:Verification Failed: 'Auth' ['CRV1:R,E:Om01:dXNlcg==:Enter PIN']",
        ">STATE:1700000002,EXITING,auth-failure,,,,,",
    ])
    .await;
    assert_eq!(
        t.event(&id).await,
        EngineEvent::Failed(FailureClass::UnsupportedInput)
    );
}

/// B15: an expired auth-token also says Verification Failed, then restarts:
/// transport, the same openvpn released on the next start (B14).
#[tokio::test]
async fn auth_token_expiry_retries() {
    let mut t = T::new();
    let id = TunnelId::new(1, 1);
    let mut m = t.connect(&id).await;
    t.up(&id, &mut m).await;
    m.send(&[
        ">PASSWORD:Auth-Token:tok-SECRET-123",
        ">PASSWORD:Verification Failed: 'Auth'",
        ">STATE:1700000003,RECONNECTING,auth-failure (auth-token),,,,,",
        ">HOLD:Waiting for hold release:2",
    ])
    .await;
    assert_eq!(
        t.event(&id).await,
        EngineEvent::Failed(FailureClass::Transport)
    );
    t.ovpn.hold(&id);
    t.quiet().await;
    t.ovpn.start(&id, &ovpn_spec("a", false), "tk0");
    m.expect(&["hold release"]).await;
    assert_eq!(t.started(), 1, "no second openvpn");
}

/// V34 (openvpn half): openvpn dying on its own fails its Tunnel as a crash.
#[tokio::test]
async fn engine_crash_cleanup() {
    let mut t = T::new();
    let id = TunnelId::new(1, 1);
    let mut m = t.connect(&id).await;
    t.up(&id, &mut m).await;
    t.kill(0);
    assert_eq!(
        t.next().await,
        Report::Crashed {
            engine: Engine::Openvpn2,
            tunnels: vec![id],
        }
    );
    t.quiet().await;
}

/// client_cert: cert + key asked before openvpn starts, sent inline over
/// the pipe; anything but PEM is refused (it could close the block).
#[tokio::test]
async fn certificate_before_spawn() {
    let mut t = T::new();
    let id = TunnelId::new(1, 1);
    t.ovpn.start(&id, &ovpn_spec("a", true), "tk0");
    let EngineEvent::Prompt(p) = t.event(&id).await else {
        panic!("certificate prompt");
    };
    assert_eq!(p.kind, PromptKind::Certificate);
    assert!(p.fields.iter().all(|f| f.secret && f.blob && !f.one_time));
    assert_eq!(t.started(), 0, "not before the answer");
    t.ovpn.answer(&id, values(&[("cert", CERT), ("key", KEY)]));
    let _m = t.attach().await;
    let text = t.config_text(0).await;
    assert!(text.starts_with(CONFIG));
    assert!(text.ends_with(&format!("<cert>\n{CERT}</cert>\n<key>\n{KEY}</key>\n")));
    let args = t.seen.lock().unwrap().started[0].args.join(" ");
    assert!(!args.contains("SECRET"), "V5: no secret in argv");

    let id = TunnelId::new(1, 2);
    t.ovpn.start(&id, &ovpn_spec("b", true), "tk1");
    assert!(matches!(t.event(&id).await, EngineEvent::Prompt(_)));
    let evil = "-----BEGIN CERTIFICATE-----\nMIIB\n</cert>\nup /bin/sh\n-----END CERTIFICATE-----";
    t.ovpn.answer(&id, values(&[("cert", evil), ("key", KEY)]));
    assert_eq!(
        t.event(&id).await,
        EngineEvent::Failed(FailureClass::Unclassified)
    );
    assert_eq!(t.started(), 1);
}

/// auth-nocache: a re-ask while up is a re-auth; the answer resumes it.
#[tokio::test]
async fn reauth_while_up() {
    let mut t = T::new();
    let id = TunnelId::new(1, 1);
    let mut m = t.connect(&id).await;
    t.up(&id, &mut m).await;
    m.send(&[">PASSWORD:Need 'Auth' username/password"]).await;
    assert_eq!(t.event(&id).await, EngineEvent::Reauth);
    assert!(matches!(t.event(&id).await, EngineEvent::Prompt(_)));
    t.ovpn.answer(
        &id,
        values(&[("username", "alice"), ("password", PASSWORD)]),
    );
    m.expect(&["username \"Auth\" \"alice\""]).await;
    assert_eq!(t.event(&id).await, EngineEvent::Resumed);
}

/// openvpn that never dials in (bad config, exits early) fails the attempt.
#[tokio::test]
async fn no_management_fails() {
    let mut t = T::new();
    t.seen.lock().unwrap().mute = true;
    let id = TunnelId::new(1, 1);
    t.ovpn.start(&id, &ovpn_spec("a", false), "tk0");
    assert_eq!(
        t.event(&id).await,
        EngineEvent::Failed(FailureClass::Unclassified)
    );
    t.quiet().await;
}

/// The real driver + adapter on the in-memory platform, one OpenVPN
/// Tunnel connected (no openvpn answered yet).
struct Rig {
    tunnels: Arc<Tunnels<FakePlatform, EngineSet>>,
    os: FakePlatform,
    seen: Arc<Mutex<Seen>>,
    mgmt_rx: mpsc::UnboundedReceiver<UnixStream>,
    events: mpsc::Receiver<DaemonMsg>,
    conn: u64,
    id: TunnelId,
    _dir: TempDir,
}

const PUSH: [&str; 2] = [
    ">LOG:1700000000,,PUSH: Received control message: 'PUSH_REPLY,route 10.1.0.0 255.255.0.0,topology subnet,ifconfig 10.8.0.2 255.255.255.0,dhcp-option DNS 10.8.0.1,dhcp-option DOMAIN corp.example'",
    ">STATE:1700000001,CONNECTED,SUCCESS,10.8.0.2,203.0.113.9,1194,192.168.1.2,51234",
];

fn creds() -> [String; 2] {
    [
        "username \"Auth\" \"alice\"".to_owned(),
        format!("password \"Auth\" \"{PASSWORD}\""),
    ]
}

impl Rig {
    async fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let os = FakePlatform::new();
        let (journal, _) = Journal::open(&dir.path().join("journal"), &os)
            .await
            .unwrap();
        let hub = Arc::new(Hub::new(1));
        let (events_tx, events) = mpsc::channel(4096);
        let conn = hub
            .attach(0, events_tx, tokio::spawn(async {}).abort_handle())
            .unwrap();
        let (mgmt_tx, mgmt_rx) = mpsc::unbounded_channel();
        let seen = Arc::new(Mutex::new(Seen {
            mgmt: Some(mgmt_tx),
            ..Seen::default()
        }));
        let fake = Arc::new(FakeOpenvpn(seen.clone()));
        let (reports_tx, reports) = mpsc::unbounded_channel();
        // Never started here: every Tunnel of these tests is OpenVPN.
        let charon = Charon::spawn(
            fake.clone(),
            charon::Config::new(dir.path()),
            reports_tx.clone(),
        );
        let ovpn = Openvpn2::spawn(fake.clone(), config(dir.path()), reports_tx.clone());
        let oc = tunnelkeeper_daemon::openconnect::Openconnect::spawn(
            fake,
            tunnelkeeper_daemon::openconnect::Config::new(),
            reports_tx,
        );
        let tunnels = Tunnels::new(
            os.clone(),
            EngineSet::new(charon, ovpn, oc),
            hub.clone(),
            journal,
            || 0.0,
        )
        .await;
        tokio::spawn(tunnels.clone().run(reports));
        let id = tunnels.connect(ovpn_spec("a", false), conn).await.unwrap();
        Self {
            tunnels,
            os,
            seen,
            mgmt_rx,
            events,
            conn,
            id,
            _dir: dir,
        }
    }

    async fn state(&self, want: TunnelState) -> TunnelInfo {
        for _ in 0..1000 {
            let info = self.tunnels.info(&self.id).await.unwrap();
            if info.state == want {
                return info;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        panic!("never {want:?}: {:?}", self.tunnels.info(&self.id).await);
    }

    /// The next openvpn's management connection, past its first hold.
    async fn mgmt(&mut self) -> Mgmt {
        let s = tokio::time::timeout(Duration::from_secs(10), self.mgmt_rx.recv())
            .await
            .expect("openvpn dialed in")
            .unwrap();
        let (r, w) = s.into_split();
        let mut m = Mgmt {
            lines: BufReader::new(r).lines(),
            w,
        };
        m.send(&[">HOLD:Waiting for hold release:0"]).await;
        m.expect(&["state on", "log on", "hold release"]).await;
        m
    }

    /// First openvpn: credentials asked and answered by the user, `PUSH`, up.
    async fn first_up(&mut self) -> Mgmt {
        let mut m = self.mgmt().await;
        m.send(&[">PASSWORD:Need 'Auth' username/password"]).await;
        let info = self.state(TunnelState::NeedsInput).await;
        self.tunnels
            .answer(
                self.conn,
                &info.prompt.expect("prompt open"),
                values(&[("username", "alice"), ("password", PASSWORD)]),
            )
            .await
            .unwrap();
        let creds = creds();
        m.expect(&creds.each_ref().map(String::as_str)).await;
        m.send(&PUSH).await;
        self.state(TunnelState::Up).await;
        m
    }

    fn started(&self) -> usize {
        self.seen.lock().unwrap().started.len()
    }

    /// Events since the last call: no prompt opened, never `failed`.
    fn no_prompt_no_failure(&mut self) {
        while let Ok(msg) = self.events.try_recv() {
            if let DaemonMsg::Event(frame) = msg {
                match &frame.event {
                    Event::Prompt(_) => panic!("{:?}", frame.event),
                    Event::Tunnel(t) => assert_ne!(t.state, TunnelState::Failed, "{t:?}"),
                    _ => {}
                }
            }
        }
    }
}

/// B14 + V23 through the real driver: a transport failure leaves openvpn
/// held with its tun, routes stay; the retry releases the same openvpn and
/// the stored answer goes back with no prompt.
#[tokio::test]
async fn reconnect_holds_process() {
    let mut r = Rig::new().await;
    let mut m = r.first_up().await;
    let routed = |os: &FakePlatform| {
        let net: ipnet::IpNet = "10.1.0.0/16".parse().unwrap();
        os.state().routes.iter().any(|r| r.dest == net)
    };
    assert!(routed(&r.os));
    while r.events.try_recv().is_ok() {}

    // Gateway silent: openvpn restarts into its hold; routes held, openvpn kept.
    m.send(&[
        ">STATE:1700000002,RECONNECTING,ping-restart,,,,,",
        ">HOLD:Waiting for hold release:2",
    ])
    .await;
    r.state(TunnelState::Reconnecting).await;
    assert!(routed(&r.os), "V23");
    // After the 2 s backoff: the same openvpn released, stored answer, no prompt.
    let creds = creds();
    let creds = creds.each_ref().map(String::as_str);
    m.expect(&["hold release"]).await;
    m.send(&[">PASSWORD:Need 'Auth' username/password"]).await;
    m.expect(&creds).await;
    m.send(&PUSH).await;
    r.state(TunnelState::Up).await;
    assert_eq!(r.started(), 1, "B14: one openvpn");

    // auth-nocache: every renegotiation re-asks while up. The stored answer
    // goes back with no prompt, twice: Resumed confirms it each time, so the
    // second re-ask is not taken for a rejection.
    for _ in 0..2 {
        m.send(&[">PASSWORD:Need 'Auth' username/password"]).await;
        m.expect(&creds).await;
        r.state(TunnelState::Up).await;
    }
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(r.tunnels.info(&r.id).await.unwrap().state, TunnelState::Up);
    r.no_prompt_no_failure();

    // Disconnect stops it.
    r.tunnels.disconnect(&r.id).await.unwrap();
    assert!(
        m.lines.next_line().await.unwrap().is_none(),
        "management closed"
    );
}

/// V41 (B46): a restart whose push changes (dynamic pool: new `ifconfig`,
/// new DNS) makes openvpn close its tun and reopen it as nobody; macOS
/// refuses that (`>FATAL:Cannot open utun device`). The Daemon replaces
/// that openvpn at the NOTE line: a fresh one on the same tun once the old
/// one is gone, stored answers with no prompt, the new push applied in
/// full and the old one reverted; the Tunnel never fails.
#[tokio::test]
async fn pushed_change_on_restart_respawns() {
    let mut r = Rig::new().await;
    let mut m = r.first_up().await;
    let addr = |os: &FakePlatform| -> Vec<String> {
        os.state()
            .addresses
            .iter()
            .map(|a| a.addr.to_string())
            .collect()
    };
    let dns = |os: &FakePlatform| -> Vec<Vec<std::net::IpAddr>> {
        os.state().dns.values().map(|d| d.servers.clone()).collect()
    };
    assert_eq!(addr(&r.os), ["10.8.0.2/24"]);
    assert_eq!(
        dns(&r.os),
        [["10.8.0.1".parse::<std::net::IpAddr>().unwrap()]]
    );
    while r.events.try_recv().is_ok() {}

    // B46 sequence, as openvpn 2.7.9 logged it (init.c do_up).
    m.send(&[
        ">STATE:1700000002,RECONNECTING,ping-restart,,,,,",
        ">HOLD:Waiting for hold release:2",
    ])
    .await;
    r.state(TunnelState::Reconnecting).await;
    let creds = creds();
    let creds = creds.each_ref().map(String::as_str);
    m.expect(&["hold release"]).await;
    m.send(&[">PASSWORD:Need 'Auth' username/password"]).await;
    m.expect(&creds).await;
    m.send(&[
        ">LOG:1700000003,,PUSH: Received control message: 'PUSH_REPLY,route 10.1.0.0 255.255.0.0,topology subnet,ifconfig 10.8.0.6 255.255.255.0,dhcp-option DNS 10.8.0.9,dhcp-option DOMAIN corp.example'",
        ">LOG:1700000003,I,NOTE: Pulled options changed on restart, will need to close and reopen TUN/TAP device.",
        ">LOG:1700000004,F,Cannot open utun device: Operation not permitted",
        ">FATAL:Cannot open utun device",
    ])
    .await;

    // A fresh openvpn, started only once the old one is gone, same argv
    // (same tun, same socket); the stored answer, no prompt.
    let mut m2 = r.mgmt().await;
    {
        let seen = r.seen.lock().unwrap();
        assert_eq!(seen.started.len(), 2);
        assert_eq!(seen.started[1].earlier_alive, 0, "old openvpn still alive");
        assert_eq!(seen.started[0].args, seen.started[1].args);
    }
    assert!(
        m.lines.next_line().await.unwrap().is_none(),
        "old management closed"
    );
    m2.send(&[">PASSWORD:Need 'Auth' username/password"]).await;
    m2.expect(&creds).await;
    m2.send(&[
        ">LOG:1700000005,,PUSH: Received control message: 'PUSH_REPLY,route 10.1.0.0 255.255.0.0,topology subnet,ifconfig 10.8.0.6 255.255.255.0,dhcp-option DNS 10.8.0.9,dhcp-option DOMAIN corp.example'",
        ">STATE:1700000006,CONNECTED,SUCCESS,10.8.0.6,203.0.113.9,1194,192.168.1.2,51234",
    ])
    .await;
    r.state(TunnelState::Up).await;
    assert_eq!(
        addr(&r.os),
        ["10.8.0.6/24"],
        "new address, old one reverted"
    );
    assert_eq!(
        dns(&r.os),
        [["10.8.0.9".parse::<std::net::IpAddr>().unwrap()]]
    );
    assert!(
        r.os.state()
            .routes
            .iter()
            .any(|x| x.dest == "10.1.0.0/16".parse::<ipnet::IpNet>().unwrap()),
        "routes re-applied"
    );
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(r.tunnels.info(&r.id).await.unwrap().state, TunnelState::Up);
    assert_eq!(r.started(), 2);
    r.no_prompt_no_failure();
}

/// V41 + client_cert: the fresh openvpn needs cert + key again before it
/// starts (they reach openvpn only through its config pipe).
#[tokio::test]
async fn respawn_asks_certificate_again() {
    let mut t = T::new();
    let id = TunnelId::new(1, 1);
    t.ovpn.start(&id, &ovpn_spec("a", true), "tk0");
    assert!(matches!(t.event(&id).await, EngineEvent::Prompt(_)));
    t.ovpn.answer(&id, values(&[("cert", CERT), ("key", KEY)]));
    let mut m = t.attach().await;
    m.send(&[">PASSWORD:Need 'Auth' username/password"]).await;
    assert!(matches!(t.event(&id).await, EngineEvent::Prompt(_)));
    t.ovpn.answer(
        &id,
        values(&[("username", "alice"), ("password", PASSWORD)]),
    );
    m.expect(&[
        "username \"Auth\" \"alice\"",
        &format!("password \"Auth\" \"{PASSWORD}\""),
    ])
    .await;
    m.send(&[">LOG:1700000003,I,NOTE: Pulled options changed on restart, will need to close and reopen TUN/TAP device."])
        .await;
    assert_eq!(t.event(&id).await, EngineEvent::TunReset);
    let EngineEvent::Prompt(p) = t.event(&id).await else {
        panic!("certificate prompt");
    };
    assert_eq!(p.kind, PromptKind::Certificate);
    assert!(!t.alive(0), "asked only once the old openvpn is gone");
    assert_eq!(t.started(), 1);
    t.ovpn.answer(&id, values(&[("cert", CERT), ("key", KEY)]));
    let _m2 = t.attach().await;
    assert!(
        t.config_text(1)
            .await
            .ends_with(&format!("<cert>\n{CERT}</cert>\n<key>\n{KEY}</key>\n"))
    );
}

/// V38: drain while the old openvpn is still stopping (respawn pending):
/// once drain resolves, no fresh openvpn starts.
#[tokio::test]
async fn drain_cancels_respawn() {
    let mut t = T::new();
    t.seen.lock().unwrap().stubborn = true;
    let id = TunnelId::new(1, 1);
    let mut m = t.connect(&id).await;
    m.send(&[">LOG:1700000003,I,NOTE: Pulled options changed on restart, will need to close and reopen TUN/TAP device."])
        .await;
    assert_eq!(t.event(&id).await, EngineEvent::TunReset);
    assert!(t.alive(0), "SIGTERM ignored: still stopping");
    tokio::time::timeout(Duration::from_secs(10), t.ovpn.drain())
        .await
        .expect("drained in time");
    assert!(!t.alive(0));
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(t.started(), 1, "no openvpn after drain");
    t.quiet().await;
}

/// V38 (adapter half): `drain` stops every openvpn, one the driver already
/// stopped and one still up, and resolves only once both have exited.
#[tokio::test]
async fn drain_waits_for_exit() {
    let mut t = T::new();
    let (a, b) = (TunnelId::new(1, 1), TunnelId::new(1, 2));
    t.ovpn.start(&a, &ovpn_spec("a", false), "tk0");
    let _ma = t.attach().await;
    t.ovpn.start(&b, &ovpn_spec("b", false), "tk1");
    let _mb = t.attach().await;
    assert!(t.alive(0) && t.alive(1));
    t.ovpn.stop(&a);
    tokio::time::timeout(Duration::from_secs(10), t.ovpn.drain())
        .await
        .expect("drained in time");
    assert!(!t.alive(0) && !t.alive(1), "every openvpn exited");
}
