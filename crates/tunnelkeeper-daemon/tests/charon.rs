//! T23: the charon adapter against a scripted VICI server, with /bin/sleep
//! standing in for charon. Tests per §V: V16 `ipsec_exact_proposals` (L0
//! VICI fake), V34 `engine_crash_cleanup` (charon half: one report for all
//! its Tunnels), V5/V2 `charon_conf_and_secrets` (L0 half; L1 → T28).
//! B13: `failed_initiate_ends_attempt`; `reconnect_reuses_secrets` runs the
//! real driver + adapter through a transport failure (V23, §C.secret).
#![forbid(unsafe_code)]

mod common;

use std::collections::{BTreeMap, VecDeque};
use std::ffi::OsString;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use common::ipsec_spec;
use ipnet::IpNet;
use tempfile::TempDir;
use tokio::io::AsyncWriteExt;
use tokio::sync::mpsc;
use tunnelkeeper_api::wire::{AnswerValues, Engine, PromptKind, TunnelId};
use tunnelkeeper_daemon::charon::{self, Charon, Config};
use tunnelkeeper_daemon::engine::{EngineEvent, FailureClass, Pushed, Report};
use tunnelkeeper_daemon::launcher::{Redact, Running, Spawn, Spawner, Verified};
use tunnelkeeper_daemon::tunnel::ConnectSpec;
use tunnelkeeper_daemon::vici::{Message, Packet, read_packet};

#[derive(Default)]
struct Seen {
    requests: Vec<(String, Message)>,
    pids: Vec<u32>,
    envs: Vec<Vec<(OsString, OsString)>>,
    /// The redactor of each charon spawned, in order.
    redacts: Vec<Redact>,
    push: Option<mpsc::UnboundedSender<Packet>>,
    /// Per `initiate`, in order: events sent before the answer, and success
    /// (None: no answer, as charon waiting for an exchange that never comes).
    /// None left: success at once.
    initiates: VecDeque<(Vec<Packet>, Option<bool>)>,
}

/// Binds the VICI socket the adapter waits for and runs /bin/sleep.
struct FakeCharon {
    vici: PathBuf,
    seen: Arc<Mutex<Seen>>,
}

impl Spawner for FakeCharon {
    fn spawn(&self, _engine: Engine, mut spawn: Spawn) -> Result<Running, String> {
        let listener = tokio::net::UnixListener::bind(&self.vici).map_err(|e| e.to_string())?;
        let (tx, rx) = mpsc::unbounded_channel();
        {
            let mut seen = self.seen.lock().unwrap();
            seen.push = Some(tx);
            seen.envs.push(spawn.env.clone());
            seen.redacts.push(spawn.redact.clone());
        }
        tokio::spawn(serve(listener, self.seen.clone(), rx));
        spawn.args = vec!["600".into()];
        let running = Verified::unchecked(Engine::Charon, "/bin/sleep")
            .spawn(spawn)
            .map_err(|e| e.to_string())?;
        self.seen.lock().unwrap().pids.push(running.pid);
        Ok(running)
    }
}

/// The first connection (the adapter's main one) gets the pushed events.
async fn serve(
    listener: tokio::net::UnixListener,
    seen: Arc<Mutex<Seen>>,
    push: mpsc::UnboundedReceiver<Packet>,
) {
    let mut push = Some(push);
    while let Ok((stream, _)) = listener.accept().await {
        tokio::spawn(connection(stream, seen.clone(), push.take()));
    }
}

async fn pushed_event(push: &mut Option<mpsc::UnboundedReceiver<Packet>>) -> Option<Packet> {
    match push {
        Some(rx) => rx.recv().await,
        None => std::future::pending().await,
    }
}

/// Confirms registrations, answers commands (`initiate` per script, the
/// rest `success = yes`), records them, sends pushed events.
async fn connection(
    stream: tokio::net::UnixStream,
    seen: Arc<Mutex<Seen>>,
    mut push: Option<mpsc::UnboundedReceiver<Packet>>,
) {
    let (mut r, mut w) = stream.into_split();
    loop {
        let out = tokio::select! {
            p = read_packet(&mut r) => match p {
                Ok(Some(Packet::Register(_))) => vec![Packet::Confirm],
                Ok(Some(Packet::Request(name, msg))) => {
                    let mut seen = seen.lock().unwrap();
                    let (mut out, ok) = match name.as_str() {
                        "initiate" => seen.initiates.pop_front().unwrap_or((Vec::new(), Some(true))),
                        _ => (Vec::new(), Some(true)),
                    };
                    seen.requests.push((name, msg));
                    if let Some(ok) = ok {
                        let success = if ok { "yes" } else { "no" };
                        out.push(Packet::Response(Message::new().kv("success", success)));
                    }
                    out
                }
                _ => return,
            },
            Some(ev) = pushed_event(&mut push) => vec![ev],
        };
        for p in out {
            if w.write_all(&p.encode().unwrap()).await.is_err() {
                return;
            }
        }
    }
}

/// The test's side of the fake charon: what it was asked, what to send.
struct Vici(Arc<Mutex<Seen>>);

impl Vici {
    fn requests(&self, name: &str) -> Vec<Message> {
        let seen = self.0.lock().unwrap();
        seen.requests
            .iter()
            .filter(|(n, _)| n == name)
            .map(|(_, m)| m.clone())
            .collect()
    }

    async fn wait_for(&self, name: &str, n: usize) {
        for _ in 0..500 {
            if self.requests(name).len() >= n {
                return;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        panic!("no {n}× {name}: {:?}", self.0.lock().unwrap().requests);
    }

    fn push(&self, name: &str, msg: Message) {
        let seen = self.0.lock().unwrap();
        seen.push
            .as_ref()
            .expect("charon running")
            .send(Packet::Event(name.into(), msg))
            .unwrap();
    }
}

struct T {
    charon: Charon,
    reports: mpsc::UnboundedReceiver<Report>,
    seen: Arc<Mutex<Seen>>,
    dir: TempDir,
}

const PSK: &str = "s3cret-psk-value";
const PASSWORD: &str = "hunter2-password";

fn values(pairs: &[(&str, &str)]) -> AnswerValues {
    AnswerValues(
        pairs
            .iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect::<BTreeMap<_, _>>(),
    )
}

impl T {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let config = Config::new(dir.path());
        let seen = Arc::new(Mutex::new(Seen::default()));
        let fake = FakeCharon {
            vici: config.vici_path(),
            seen: seen.clone(),
        };
        let (tx, reports) = mpsc::unbounded_channel();
        let charon = Charon::spawn(Arc::new(fake), config, tx);
        Self {
            charon,
            reports,
            seen,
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

    fn requests(&self, name: &str) -> Vec<Message> {
        Vici(self.seen.clone()).requests(name)
    }

    async fn wait_for(&self, name: &str, n: usize) {
        Vici(self.seen.clone()).wait_for(name, n).await;
    }

    fn push(&self, name: &str, msg: Message) {
        Vici(self.seen.clone()).push(name, msg);
    }

    /// Start, answer both prompts, wait for `initiate`.
    async fn connect(&mut self, id: &TunnelId, spec: &ConnectSpec) {
        let initiated = self.requests("initiate").len();
        self.charon.start(id, spec);
        let EngineEvent::Prompt(psk) = self.event(id).await else {
            panic!("psk prompt first");
        };
        assert_eq!(psk.kind, PromptKind::Psk);
        assert!(psk.fields.iter().all(|f| f.secret && !f.one_time));
        self.charon.answer(id, values(&[("psk", PSK)]));
        let EngineEvent::Prompt(creds) = self.event(id).await else {
            panic!("credentials prompt second");
        };
        assert_eq!(creds.kind, PromptKind::Xauth);
        let names: Vec<&str> = creds.fields.iter().map(|f| f.name.as_str()).collect();
        assert_eq!(names, ["username", "password"]);
        self.charon
            .answer(id, values(&[("username", "alice"), ("password", PASSWORD)]));
        self.wait_for("initiate", initiated + 1).await;
    }
}

fn nets(list: &[&str]) -> Vec<IpNet> {
    list.iter().map(|s| s.parse().unwrap()).collect()
}

/// V16: IKE and ESP proposals reach charon exactly as the Profile lists
/// them: order and duplicates kept, nothing appended.
#[tokio::test]
async fn ipsec_exact_proposals() {
    let mut t = T::new();
    let id = TunnelId::new(1, 1);
    let mut spec = ipsec_spec("a", None);
    let ipsec = spec.ipsec.as_mut().unwrap();
    ipsec.ike_proposals = vec![
        "aes256-sha256-modp2048".into(),
        "aes128-sha1-modp1024".into(),
        "aes256-sha256-modp2048".into(),
    ];
    ipsec.esp_proposals = vec!["aes256gcm16".into(), "aes128-sha1-modp2048".into()];
    let ipsec = ipsec.clone();
    t.connect(&id, &spec).await;
    let [load] = t.requests("load-conn").try_into().expect("one load-conn");
    let conn = charon::conn_name(&id);
    let peer = load.sub(&conn).expect("conn section");
    assert_eq!(peer.strs("proposals"), ipsec.ike_proposals);
    let child = peer
        .sub("children")
        .and_then(|c| c.sub(&conn))
        .expect("child");
    assert_eq!(child.strs("esp_proposals"), ipsec.esp_proposals);
    assert_eq!(peer.str("aggressive"), Some("yes"));
    assert_eq!(
        peer.str("keyingtries"),
        Some("1"),
        "the Daemon owns retries (V3, V4)"
    );
    assert_eq!(
        peer.sub("local-2").and_then(|l| l.str("xauth_id")),
        Some("alice")
    );
}

/// V5, V2: secrets reach charon only by `load-shared`; the conf it reads
/// holds none and turns off every route, VIP and DNS install. Owners keep
/// IPsec Tunnels' secrets apart (§C.secret T23).
#[tokio::test]
async fn charon_conf_and_secrets() {
    let mut t = T::new();
    let id = TunnelId::new(1, 1);
    t.connect(&id, &ipsec_spec("a", Some("gw.example"))).await;

    let conf_path = t.dir.path().join("strongswan.conf");
    let conf = std::fs::read_to_string(&conf_path).unwrap();
    for line in [
        "install_routes = no",
        "install_virtual_ip = no",
        "routing_table = 0",
    ] {
        assert!(conf.contains(line), "{line}");
    }
    assert!(!conf.contains(PSK) && !conf.contains(PASSWORD));
    assert!(!conf.contains("resolve") && !conf.contains("updown") && !conf.contains("attr"));
    let mode = std::fs::metadata(&conf_path).unwrap().permissions().mode();
    assert_eq!(mode & 0o777, 0o600);
    let env = t.seen.lock().unwrap().envs[0].clone();
    assert_eq!(
        env,
        [(
            OsString::from("STRONGSWAN_CONF"),
            conf_path.into_os_string()
        )]
    );

    let shared = t.requests("load-shared");
    let [psk, user] = shared.try_into().expect("two secrets");
    assert_eq!((psk.str("type"), psk.str("data")), (Some("IKE"), Some(PSK)));
    assert_eq!(psk.strs("owners"), ["gw.example"]);
    assert_eq!(
        (user.str("type"), user.str("data")),
        (Some("XAUTH"), Some(PASSWORD))
    );
    assert_eq!(user.strs("owners"), ["alice", "gw.example"]);
    for (name, msg) in &t.seen.lock().unwrap().requests {
        if name != "load-shared" {
            let dump = format!("{msg:?}");
            assert!(!dump.contains(PSK), "{name}");
        }
    }
    for dir_entry in std::fs::read_dir(t.dir.path()).unwrap() {
        let path = dir_entry.unwrap().path();
        if path.is_file() {
            let bytes = std::fs::read(&path).unwrap();
            let text = String::from_utf8_lossy(&bytes);
            assert!(!text.contains(PSK) && !text.contains(PASSWORD), "{path:?}");
        }
    }
}

fn ike_sa(conn: &str, up: bool, children: Option<Message>) -> Message {
    let mut ike = Message::new()
        .kv("uniqueid", "1")
        .kv("remote-host", "203.0.113.7")
        .list("local-vips", ["10.9.0.5"])
        .list("dns", ["10.9.0.1"])
        .list("dns-domains", ["corp.example,Lab.Example."]);
    if let Some(c) = children {
        ike = ike.section("child-sas", c);
    }
    let mut m = Message::new();
    if up {
        m = m.kv("up", "yes");
    }
    m.section(conn, ike)
}

/// Child up → `Configured` (VIP, Gateway address, selectors as routes, DNS
/// from the patched keys); a repeat changes nothing; the IKE_SA going down
/// with none left → transport failure (reconnect).
#[tokio::test]
async fn configured_from_child_updown() {
    let mut t = T::new();
    let id = TunnelId::new(1, 1);
    t.connect(&id, &ipsec_spec("a", None)).await;
    let conn = charon::conn_name(&id);
    let children = Message::new().section(
        "c-3",
        Message::new().kv("uniqueid", "3").list(
            "remote-ts",
            ["10.1.0.0/16", "10.2.0.1..10.2.0.6", "10.3.0.0/16[tcp/443]"],
        ),
    );
    t.push("ike-updown", ike_sa(&conn, true, None));
    t.push("child-updown", ike_sa(&conn, true, Some(children.clone())));
    let selectors = nets(&[
        "10.1.0.0/16",
        "10.2.0.1/32",
        "10.2.0.2/31",
        "10.2.0.4/31",
        "10.2.0.6/32",
    ]);
    let want = Pushed {
        gateway: Some("vpn.example.net".into()),
        gateway_addr: Some("203.0.113.7".parse().unwrap()),
        addresses: nets(&["10.9.0.5/32"]),
        routes: selectors.clone(),
        dns_servers: vec!["10.9.0.1".parse().unwrap()],
        dns_domains: vec!["corp.example".into(), "lab.example".into()],
        selectors: Some(selectors),
    };
    assert_eq!(t.event(&id).await, EngineEvent::Configured(want));
    t.push("child-updown", ike_sa(&conn, true, Some(children)));
    t.quiet().await;
    t.push("ike-updown", ike_sa(&conn, false, None));
    assert_eq!(
        t.event(&id).await,
        EngineEvent::Failed(FailureClass::Transport)
    );
}

/// Alerts name the class: auth → `auth_failed` (no retry, V3); no VIP →
/// unclassified; informational alerts change nothing.
#[tokio::test]
async fn alerts_classify_failures() {
    let mut t = T::new();
    let a = TunnelId::new(1, 1);
    let b = TunnelId::new(1, 2);
    t.connect(&a, &ipsec_spec("a", Some("ga"))).await;
    t.connect(&b, &ipsec_spec("b", Some("gb"))).await;
    let alert = |kind: &str, conn: &str| {
        Message::new()
            .kv("type", kind)
            .section("ike-sa", Message::new().section(conn, Message::new()))
    };
    t.push("alert", alert("retransmit-send", &charon::conn_name(&a)));
    t.quiet().await;
    t.push("alert", alert("local-auth-failed", &charon::conn_name(&a)));
    assert_eq!(t.event(&a).await, EngineEvent::Failed(FailureClass::Auth));
    t.push("alert", alert("peer-auth-failed", &charon::conn_name(&a)));
    t.quiet().await;

    let no_vip = Message::new()
        .kv("up", "yes")
        .section(&charon::conn_name(&b), Message::new().kv("uniqueid", "2"));
    t.push("child-updown", no_vip);
    assert_eq!(
        t.event(&b).await,
        EngineEvent::Failed(FailureClass::Unclassified)
    );
}

/// V34 (charon half): charon dying fails every Tunnel on it with one report.
#[tokio::test]
async fn engine_crash_cleanup() {
    let mut t = T::new();
    let a = TunnelId::new(1, 1);
    let b = TunnelId::new(1, 2);
    t.connect(&a, &ipsec_spec("a", Some("ga"))).await;
    t.connect(&b, &ipsec_spec("b", Some("gb"))).await;
    let pids = t.seen.lock().unwrap().pids.clone();
    assert_eq!(pids.len(), 1, "one charon serves both");
    nix::sys::signal::kill(
        nix::unistd::Pid::from_raw(pids[0] as i32),
        nix::sys::signal::Signal::SIGKILL,
    )
    .unwrap();
    assert_eq!(
        t.next().await,
        Report::Crashed {
            engine: Engine::Charon,
            tunnels: vec![a, b],
        }
    );
    t.quiet().await;
}

/// Lazy start/stop: stopping the last Tunnel unloads it from charon and
/// stops charon (no crash report); the next Tunnel starts a fresh one.
#[tokio::test]
async fn lazy_start_stop() {
    let mut t = T::new();
    let a = TunnelId::new(1, 1);
    t.connect(&a, &ipsec_spec("a", None)).await;
    t.charon.stop(&a);
    t.wait_for("unload-shared", 2).await;
    let conn = charon::conn_name(&a);
    assert_eq!(t.requests("terminate")[0].str("ike"), Some(conn.as_str()));
    assert_eq!(
        t.requests("unload-conn")[0].str("name"),
        Some(conn.as_str())
    );
    t.quiet().await;

    let b = TunnelId::new(1, 2);
    t.connect(&b, &ipsec_spec("b", None)).await;
    assert_eq!(t.seen.lock().unwrap().pids.len(), 2, "fresh charon");
}

/// B13: charon raises no alert when the Gateway rejects the XAuth password;
/// the initiate's own result, classified by what came before it, ends the
/// attempt instead of leaving the Tunnel `connecting`.
#[tokio::test]
async fn failed_initiate_ends_attempt() {
    let cases = [
        (
            "log",
            Message::new().kv("msg", "XAuth authentication of 'alice' (myself) failed"),
            FailureClass::Auth,
        ),
        (
            "alert",
            Message::new().kv("type", "peer-init-unreachable"),
            FailureClass::Transport,
        ),
        (
            "log",
            Message::new().kv("msg", "unrelated"),
            FailureClass::Unclassified,
        ),
    ];
    for (name, body, class) in cases {
        let mut t = T::new();
        let id = TunnelId::new(1, 1);
        let conn = charon::conn_name(&id);
        let ev = match name {
            "alert" => body.section("ike-sa", Message::new().section(&conn, Message::new())),
            _ => body.kv("ikesa-name", &conn),
        };
        t.seen
            .lock()
            .unwrap()
            .initiates
            .push_back((vec![Packet::Event(name.into(), ev)], Some(false)));
        t.connect(&id, &ipsec_spec("a", None)).await;
        assert_eq!(t.event(&id).await, EngineEvent::Failed(class), "{name}");
        t.quiet().await;
    }

    // Another Tunnel's log line says nothing about this one.
    let other = Message::new()
        .kv("ikesa-name", "tunnelkeeper-t9-9")
        .kv("msg", "XAuth authentication of 'bob' (myself) failed");
    assert_eq!(
        charon::initiate_class("tunnelkeeper-t1-1", "log", &other),
        None
    );
}

/// charon's log lines for one XAuth exchange of `conn` (B45, kwi 2026-12-10):
/// the Gateway's request, then charon's answer.
fn xauth_exchange(conn: &str, mid: &str) -> [Message; 2] {
    let line = |l: String| Message::new().kv("ikesa-name", conn).kv("msg", l);
    [
        line(format!(
            "parsed TRANSACTION request {mid} [ HASH CPRQ(X_TYPE X_USER X_PWD) ]"
        )),
        line(format!(
            "generating TRANSACTION response {mid} [ HASH CPRP(X_USER X_PWD) ]"
        )),
    ]
}

/// V40 (B45): a FortiGate rejects XAuth credentials by asking for them
/// again in a new exchange of the same IKE_SA; charon answers each time,
/// never fails and waits ~30 s. The re-ask ends the attempt at once as
/// `auth_failed`, without waiting for the initiate's result.
#[tokio::test]
async fn xauth_reask_is_auth_failed() {
    let mut t = T::new();
    let id = TunnelId::new(1, 1);
    let conn = charon::conn_name(&id);
    let mut lines: Vec<Packet> = ["2876812634", "1520437786", "3954017295"]
        .iter()
        .flat_map(|mid| xauth_exchange(&conn, mid))
        .map(|m| Packet::Event("log".into(), m))
        .collect();
    lines.push(Packet::Event(
        "log".into(),
        Message::new().kv("ikesa-name", &conn).kv(
            "msg",
            "queueing INFORMATIONAL_V1 request as tasks still active",
        ),
    ));
    t.seen.lock().unwrap().initiates.push_back((lines, None));
    t.connect(&id, &ipsec_spec("a", None)).await;
    let event = tokio::time::timeout(Duration::from_secs(2), t.event(&id))
        .await
        .expect("re-ask ends the attempt at once");
    assert_eq!(event, EngineEvent::Failed(FailureClass::Auth));
    t.quiet().await;
    t.charon.stop(&id);
    t.wait_for("terminate", 1).await;
}

/// Not a re-ask: the first request, a retransmit (same message id) and
/// another Tunnel's exchanges.
#[test]
fn xauth_first_ask_and_retransmit_are_no_reask() {
    let conn = "tunnelkeeper-t1-1";
    let see = |w: &mut charon::InitiateWatch, m: &Message| w.see("log", m);
    let mut w = charon::InitiateWatch::new(conn);
    let [ask, answer] = xauth_exchange(conn, "100");
    assert!(!see(&mut w, &ask), "first ask");
    assert!(!see(&mut w, &answer));
    assert!(!see(&mut w, &ask), "retransmit of the answered request");
    for m in xauth_exchange("tunnelkeeper-t9-9", "200") {
        assert!(!see(&mut w, &m), "other conn");
    }
    let mode_cfg = Message::new().kv("ikesa-name", conn).kv(
        "msg",
        "parsed TRANSACTION request 300 [ HASH CPRQ(ADDR DNS) ]",
    );
    assert!(!see(&mut w, &mode_cfg), "Mode Config is no XAuth");
    assert_eq!(w.class(), None);
    let [reask, _] = xauth_exchange(conn, "400");
    assert!(see(&mut w, &reask), "new exchange after an answer");
}

/// The real driver with the charon adapter: a transport failure keeps the
/// routes (V23), the retry answers both prompts from the Tunnel's stored
/// secrets (no prompt event) on a fresh charon, and the Tunnel is up again.
#[tokio::test]
async fn reconnect_reuses_secrets() {
    use tunnelkeeper_api::wire::{DaemonMsg, Event, TunnelState};
    use tunnelkeeper_daemon::engine::EngineSet;
    use tunnelkeeper_daemon::hub::Hub;
    use tunnelkeeper_daemon::journal::Journal;
    use tunnelkeeper_daemon::tunnels::Tunnels;
    use tunnelkeeper_platform::fake::FakePlatform;

    let dir = tempfile::tempdir().unwrap();
    let os = FakePlatform::new();
    let (journal, _) = Journal::open(&dir.path().join("journal"), &os)
        .await
        .unwrap();
    let hub = Arc::new(Hub::new(1));
    let (events_tx, mut events) = mpsc::channel(4096);
    let conn = hub
        .attach(0, events_tx, tokio::spawn(async {}).abort_handle())
        .unwrap();
    let config = Config::new(dir.path());
    let seen = Arc::new(Mutex::new(Seen::default()));
    let fake = Arc::new(FakeCharon {
        vici: config.vici_path(),
        seen: seen.clone(),
    });
    let (reports_tx, reports) = mpsc::unbounded_channel();
    let charon = Charon::spawn(fake.clone(), config, reports_tx.clone());
    // Never started here: every Tunnel of this test is IPsec.
    let openvpn = tunnelkeeper_daemon::openvpn::Openvpn2::spawn(
        fake.clone(),
        tunnelkeeper_daemon::openvpn::Config::new(dir.path()),
        reports_tx.clone(),
    );
    let oc = tunnelkeeper_daemon::openconnect::Openconnect::spawn(
        fake,
        tunnelkeeper_daemon::openconnect::Config::new(),
        reports_tx,
    );
    let tunnels = Tunnels::new(
        os.clone(),
        EngineSet::new(charon, openvpn, oc),
        hub.clone(),
        journal,
        || 0.0,
    )
    .await;
    tokio::spawn(tunnels.clone().run(reports));
    let t = Vici(seen.clone());

    let id = tunnels.connect(ipsec_spec("a", None), conn).await.unwrap();
    let state = |want: TunnelState| {
        let tunnels = tunnels.clone();
        let id = id.clone();
        async move {
            for _ in 0..1000 {
                let info = tunnels.info(&id).await.unwrap();
                if info.state == want {
                    return info;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            panic!("never {want:?}: {:?}", tunnels.info(&id).await);
        }
    };
    for answer in [
        values(&[("psk", PSK)]),
        values(&[("username", "alice"), ("password", PASSWORD)]),
    ] {
        let info = state(TunnelState::NeedsInput).await;
        let prompt = info.prompt.expect("prompt open");
        tunnels.answer(conn, &prompt, answer).await.unwrap();
    }
    t.wait_for("initiate", 1).await;
    let cname = charon::conn_name(&id);
    let children = Message::new().section(
        "c-1",
        Message::new()
            .kv("uniqueid", "1")
            .list("remote-ts", ["10.1.0.0/16"]),
    );
    t.push("ike-updown", ike_sa(&cname, true, None));
    t.push("child-updown", ike_sa(&cname, true, Some(children.clone())));
    state(TunnelState::Up).await;
    let routed = |os: &FakePlatform| {
        let net: IpNet = "10.1.0.0/16".parse().unwrap();
        os.state().routes.iter().any(|r| r.dest == net)
    };
    assert!(routed(&os));
    while events.try_recv().is_ok() {}

    // Gateway gone: reconnecting, routes held, charon stopped with its last session.
    t.push("ike-updown", ike_sa(&cname, false, None));
    state(TunnelState::Reconnecting).await;
    assert!(routed(&os), "V23");

    // Retry after the 2 s backoff: stored answers, no prompt, fresh charon.
    t.wait_for("initiate", 2).await;
    assert_eq!(seen.lock().unwrap().pids.len(), 2);
    let shared = t.requests("load-shared");
    assert_eq!(shared.len(), 4);
    assert_eq!(shared[2].str("data"), Some(PSK));
    assert_eq!(shared[3].str("data"), Some(PASSWORD));
    assert_eq!(shared[3].strs("owners"), ["alice"]);
    t.push("ike-updown", ike_sa(&cname, true, None));
    t.push("child-updown", ike_sa(&cname, true, Some(children)));
    state(TunnelState::Up).await;
    while let Ok(msg) = events.try_recv() {
        if let DaemonMsg::Event(frame) = msg {
            assert!(
                !matches!(frame.event, Event::Prompt(_)),
                "{:?}",
                frame.event
            );
        }
    }
}

/// V51 (B59): charon's own lines name the XAuth/EAP user; the redactor of
/// the charon it runs on hides it, beside the PSK and password.
#[tokio::test]
async fn redactor_hides_username() {
    let mut t = T::new();
    let id = TunnelId::new(1, 1);
    t.connect(&id, &ipsec_spec("a", None)).await;
    let redact = t.seen.lock().unwrap().redacts[0].clone();
    for line in [
        "loaded EAP shared key with id 'x-user' for: 'alice'",
        "XAuth authentication of 'alice' (myself) successful",
        &format!("psk {PSK} password {PASSWORD}"),
    ] {
        let out = redact(line);
        for secret in ["alice", PSK, PASSWORD] {
            assert!(!out.contains(secret), "{secret} in {out}");
        }
        assert!(out.contains("<redacted>"), "{out}");
    }
}
