//! T25: the openconnect adapter against /bin/sh scripts standing in for
//! openconnect: logins print prompts without newline and read stdin,
//! tunnels write engine-hook frames to fd 3. Tests per §V: V5/V6/V36
//! `gp_login_tunnel_and_secrets` (argv, env, stdin, reports), V3
//! `login_rejected_is_auth_once`, V7 `otp_round`, V37 `answer_line_injection`,
//! V4 + B16 `in_process_reconnect`, V34 `crash_while_held`, B20
//! `gp_saml_gateway_stage` / `saml_round_cap` / `forti_saml_skips_login`, V23 + B16
//! `respawn_reapplies` (real driver).
#![forbid(unsafe_code)]

mod common;

use std::collections::{BTreeMap, VecDeque};
use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use common::spec;
use nix::sys::signal::Signal;
use tokio::sync::mpsc;
use tunnelkeeper_api::wire::{AnswerValues, Engine, PromptKind, TunnelId, TunnelState};
use tunnelkeeper_daemon::engine::{EngineEvent, FailureClass, Report};
use tunnelkeeper_daemon::engine_hook;
use tunnelkeeper_daemon::launcher::{Running, Spawn, Spawner, Verified};
use tunnelkeeper_daemon::openconnect::{Config, Openconnect};
use tunnelkeeper_daemon::tunnel::ConnectSpec;
use tunnelkeeper_profile::{FortiSsl, Globalprotect};

const PASSWORD: &str = "hunter2-password";
const COOKIE: &str = "authcookie=SECRETCOOKIE&user=bob";
const FP: &str = "pin-sha256:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=";

struct Started {
    args: Vec<String>,
    env: Vec<(String, String)>,
    user: bool,
    pid: u32,
}

#[derive(Default)]
struct Seen {
    scripts: VecDeque<String>,
    started: Vec<Started>,
}

/// Runs the next queued script with /bin/sh, keeping the adapter's stdin,
/// fds (hook pipe at 3) and env.
struct FakeOc(Arc<Mutex<Seen>>);

impl Spawner for FakeOc {
    fn spawn(&self, engine: Engine, mut spawn: Spawn) -> Result<Running, String> {
        assert_eq!(engine, Engine::Openconnect);
        let script = self
            .0
            .lock()
            .unwrap()
            .scripts
            .pop_front()
            .expect("a script queued");
        let args = spawn
            .args
            .iter()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();
        let env = spawn
            .env
            .iter()
            .map(|(k, v)| {
                (
                    k.to_string_lossy().into_owned(),
                    v.to_string_lossy().into_owned(),
                )
            })
            .collect();
        let user = spawn.user.is_some();
        spawn.args = vec![OsString::from("-c"), OsString::from(script)];
        spawn.grace = Duration::from_millis(300);
        let running = Verified::unchecked(Engine::Openconnect, "/bin/sh")
            .spawn(spawn)
            .map_err(|e| e.to_string())?;
        self.0.lock().unwrap().started.push(Started {
            args,
            env,
            user,
            pid: running.pid,
        });
        Ok(running)
    }
}

fn values(pairs: &[(&str, &str)]) -> AnswerValues {
    AnswerValues(
        pairs
            .iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect::<BTreeMap<_, _>>(),
    )
}

fn config() -> Config {
    Config {
        login_as: None,
        same_user_login: true,
        user: "nobody".into(),
        exe: "/usr/libexec/tunnelkeeper/tunnelkeeper".into(),
        cafile: "/etc/ssl/cert.pem".into(),
        reconnect_timeout_s: 900,
        prompt_quiet: Duration::from_millis(100),
    }
}

fn gp_spec(gateway: Option<&str>) -> ConnectSpec {
    let mut s = spec("gp", None, &[]);
    s.engine = Engine::Openconnect;
    s.globalprotect = Some(Globalprotect {
        portal: "vpn.example.com".into(),
        gateway: gateway.map(Into::into),
        hip: false,
        server_cert_sha256: None,
        client_cert: false,
    });
    s
}

/// A hook frame (JSON, no single quote) as engine-hook writes it.
fn frame(reason: &str, tun: &str) -> String {
    let mut v: Vec<(String, String)> = vec![("reason".into(), reason.into())];
    if reason != "attempt-reconnect" {
        for (k, val) in [
            ("TUNDEV", tun),
            ("INTERNAL_IP4_ADDRESS", "10.9.0.2"),
            ("INTERNAL_IP4_NETMASKLEN", "24"),
            ("CISCO_SPLIT_INC", "1"),
            ("CISCO_SPLIT_INC_0_ADDR", "10.1.0.0"),
            ("CISCO_SPLIT_INC_0_MASKLEN", "16"),
            ("INTERNAL_IP4_DNS", "10.9.0.53"),
            ("CISCO_DEF_DOMAIN", "corp.example"),
        ] {
            v.push((k.into(), val.into()));
        }
    }
    let f = engine_hook::encode(v);
    assert!(!f.contains('\''));
    f.trim_end().to_owned()
}

/// Login: stdin line 1 to file, username prompt, then the cookie block.
fn login_ok(dir: &Path, n: usize) -> String {
    let f = dir.join(format!("login{n}"));
    format!(
        "read pw; printf '%s\\n' \"pw=$pw\" > '{f}'\n\
         printf 'Username: ' >&2; read u; printf '%s\\n' \"u=$u\" >> '{f}'\n\
         echo \"COOKIE='{COOKIE}'\"\n\
         echo \"HOST='gw1.example.com'\"\n\
         echo \"CONNECT_URL='https://gw1.example.com/'\"\n\
         echo \"FINGERPRINT='{FP}'\"\n\
         printf \"RESOLVE='gw1.example.com:198.51.100.7'\"\n",
        f = f.display()
    )
}

/// Tunnel: cookie to file, `connect` frame; USR1 = attempt-reconnect,
/// USR2 = reconnect (as SIGUSR2 cuts openconnect's sleep), HUP = exit 2
/// (cookie rejected).
fn tunnel(dir: &Path, n: usize, tun: &str) -> String {
    let f = dir.join(format!("tunnel{n}"));
    format!(
        "read c; printf '%s\\n' \"c=$c\" > '{f}'\n\
         A='{a}'; R='{r}'\n\
         trap 'printf \"%s\\n\" \"$A\" >&3' USR1\n\
         trap 'printf \"%s\\n\" \"$R\" >&3' USR2\n\
         trap 'exit 2' HUP\n\
         printf '%s\\n' '{c}' >&3\n\
         while :; do sleep 0.05; done\n",
        f = f.display(),
        a = frame("attempt-reconnect", tun),
        r = frame("reconnect", tun),
        c = frame("connect", tun),
    )
}

struct T {
    oc: Openconnect,
    reports: mpsc::UnboundedReceiver<Report>,
    seen: Arc<Mutex<Seen>>,
    dir: tempfile::TempDir,
}

impl T {
    fn new(scripts: impl FnOnce(&Path) -> Vec<String>) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let seen = Arc::new(Mutex::new(Seen {
            scripts: scripts(dir.path()).into(),
            ..Seen::default()
        }));
        let (tx, reports) = mpsc::unbounded_channel();
        let oc = Openconnect::spawn(Arc::new(FakeOc(seen.clone())), config(), tx);
        Self {
            oc,
            reports,
            seen,
            dir,
        }
    }

    async fn event(&mut self, id: &TunnelId) -> EngineEvent {
        match tokio::time::timeout(Duration::from_secs(10), self.reports.recv())
            .await
            .expect("report in time")
            .expect("adapter alive")
        {
            Report::Tunnel { id: got, event } if &got == id => event,
            other => panic!("expected an event for {id:?}, got {other:?}"),
        }
    }

    async fn quiet(&mut self) {
        let r = tokio::time::timeout(Duration::from_millis(400), self.reports.recv()).await;
        assert!(r.is_err(), "unexpected report {r:?}");
    }

    fn started(&self) -> usize {
        self.seen.lock().unwrap().started.len()
    }

    fn signal(&self, n: usize, sig: Signal) {
        let pid = self.seen.lock().unwrap().started[n].pid;
        nix::sys::signal::kill(nix::unistd::Pid::from_raw(pid as i32), sig).unwrap();
    }

    async fn file(&self, name: &str) -> String {
        let p: PathBuf = self.dir.path().join(name);
        for _ in 0..500 {
            if let Ok(s) = std::fs::read_to_string(&p)
                && s.ends_with('\n')
            {
                return s;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        panic!("{name} never written");
    }

    /// Password prompt answered, then fresh tun + Configured.
    async fn up(&mut self, id: &TunnelId) {
        match self.event(id).await {
            EngineEvent::Prompt(p) => assert_eq!(p.kind, PromptKind::Password),
            e => panic!("{e:?}"),
        }
        self.oc
            .answer(id, values(&[("username", "bob"), ("password", PASSWORD)]));
        assert_eq!(self.event(id).await, EngineEvent::TunReset);
        match self.event(id).await {
            EngineEvent::Configured(p) => {
                assert_eq!(p.routes, ["10.1.0.0/16".parse::<ipnet::IpNet>().unwrap()]);
                assert_eq!(
                    p.addresses,
                    ["10.9.0.2/24".parse::<ipnet::IpNet>().unwrap()]
                );
                assert_eq!(p.gateway.as_deref(), Some("gw1.example.com"));
                assert_eq!(p.gateway_addr, Some("198.51.100.7".parse().unwrap()));
                assert_eq!(p.dns_domains, ["corp.example"]);
            }
            e => panic!("{e:?}"),
        }
    }
}

/// V5 + V6 + V36: secrets only on stdin, never argv, env or reports; login
/// trusts the CA bundle (no pin), the tunnel the key seen at login.
#[tokio::test]
async fn gp_login_tunnel_and_secrets() {
    let mut t = T::new(|d| vec![login_ok(d, 0), tunnel(d, 1, "tk0")]);
    let id = TunnelId::new(1, 1);
    t.oc.start(&id, &gp_spec(None), "tk0");
    t.up(&id).await;
    assert_eq!(t.file("login0").await, format!("pw={PASSWORD}\nu=bob\n"));
    assert_eq!(t.file("tunnel1").await, format!("c={COOKIE}\n"));
    let seen = t.seen.lock().unwrap();
    let (login, tun) = (&seen.started[0], &seen.started[1]);
    let has = |a: &[String], w: &[&str]| a.windows(w.len()).any(|x| x == w);
    assert!(has(&login.args, &["--authenticate", "--protocol=gp"]));
    assert!(has(&login.args, &["--cafile", "/etc/ssl/cert.pem"]));
    assert!(has(&tun.args, &["--servercert", FP]));
    assert!(has(&tun.args, &["-i", "tk0", "-U", "nobody"]));
    assert!(!tun.args.iter().any(|a| a == "--cafile"));
    assert!(
        tun.env
            .contains(&("TUNNELKEEPER_HOOK_FD".into(), "3".into()))
    );
    assert!(!login.user, "tests run the login as ourselves");
    for s in [login, tun] {
        let all = format!("{:?}{:?}", s.args, s.env);
        for secret in [PASSWORD, "SECRETCOOKIE"] {
            assert!(!all.contains(secret), "{secret} in {all}");
        }
    }
}

/// V3: the form shown again = rejected → one Auth, nothing respawned.
#[tokio::test]
async fn login_rejected_is_auth_once() {
    let mut t = T::new(|_| {
        vec![
            "read pw; printf 'Username: ' >&2; read u; printf 'Password: ' >&2; read p; exec sleep 600"
                .into(),
        ]
    });
    let id = TunnelId::new(1, 2);
    t.oc.start(&id, &gp_spec(None), "tk0");
    assert!(matches!(t.event(&id).await, EngineEvent::Prompt(_)));
    t.oc.answer(&id, values(&[("username", "bob"), ("password", "wrong")]));
    assert_eq!(t.event(&id).await, EngineEvent::Failed(FailureClass::Auth));
    t.quiet().await;
    assert_eq!(t.started(), 1);
}

/// V7: an OTP round asks with the Gateway's message as label, one_time;
/// the code goes down stdin once.
#[tokio::test]
async fn otp_round() {
    let mut t = T::new(|d| {
        let f = d.join("otp");
        let login = login_ok(d, 0).replacen(
            "echo \"COOKIE=",
            &format!(
                "echo 'Enter the code from your token' >&2; printf 'Challenge: ' >&2; read o; printf '%s\\n' \"o=$o\" > '{}'\necho \"COOKIE=",
                f.display()
            ),
            1,
        );
        vec![login, tunnel(d, 1, "tk0")]
    });
    let id = TunnelId::new(1, 3);
    t.oc.start(&id, &gp_spec(None), "tk0");
    assert!(matches!(t.event(&id).await, EngineEvent::Prompt(_)));
    t.oc.answer(&id, values(&[("username", "bob"), ("password", PASSWORD)]));
    match t.event(&id).await {
        EngineEvent::Prompt(p) => {
            assert_eq!(p.kind, PromptKind::Otp);
            assert_eq!(p.fields.len(), 1);
            assert!(p.fields[0].secret && p.fields[0].one_time);
            assert_eq!(
                p.fields[0].label.as_deref(),
                Some("Enter the code from your token")
            );
        }
        e => panic!("{e:?}"),
    }
    t.oc.answer(&id, values(&[("otp", "123456")]));
    assert_eq!(t.event(&id).await, EngineEvent::TunReset);
    assert!(matches!(t.event(&id).await, EngineEvent::Configured(_)));
    assert_eq!(t.file("otp").await, "o=123456\n");
}

/// V37: a line break in an answer bound for stdin is refused before any
/// write; nothing starts.
#[tokio::test]
async fn answer_line_injection() {
    for (user, pw) in [("bob", "pw\nbob"), ("bob\r", "pw"), ("bob", "a\0b")] {
        let mut t = T::new(|_| Vec::new());
        let id = TunnelId::new(1, 4);
        t.oc.start(&id, &gp_spec(None), "tk0");
        assert!(matches!(t.event(&id).await, EngineEvent::Prompt(_)));
        t.oc.answer(&id, values(&[("username", user), ("password", pw)]));
        assert_eq!(
            t.event(&id).await,
            EngineEvent::Failed(FailureClass::Unclassified)
        );
        assert_eq!(t.started(), 0);
    }
}

/// V4 + B16: openconnect's own retries report Transport once; hold keeps
/// the process, start = SIGUSR2, `reconnect` → Configured with no fresh tun.
#[tokio::test]
async fn in_process_reconnect() {
    let mut t = T::new(|d| vec![login_ok(d, 0), tunnel(d, 1, "tk0")]);
    let id = TunnelId::new(1, 5);
    t.oc.start(&id, &gp_spec(None), "tk0");
    t.up(&id).await;
    t.signal(1, Signal::SIGUSR1);
    assert_eq!(
        t.event(&id).await,
        EngineEvent::Failed(FailureClass::Transport)
    );
    t.oc.hold(&id);
    t.signal(1, Signal::SIGUSR1);
    t.quiet().await;
    t.oc.start(&id, &gp_spec(None), "tk0");
    assert!(matches!(t.event(&id).await, EngineEvent::Configured(_)));
    assert_eq!(t.started(), 2, "one login, one tunnel");
}

/// V34: the tunnel dying while held is still a crash.
#[tokio::test]
async fn crash_while_held() {
    let mut t = T::new(|d| vec![login_ok(d, 0), tunnel(d, 1, "tk0")]);
    let id = TunnelId::new(1, 6);
    t.oc.start(&id, &gp_spec(None), "tk0");
    t.up(&id).await;
    t.signal(1, Signal::SIGUSR1);
    assert_eq!(
        t.event(&id).await,
        EngineEvent::Failed(FailureClass::Transport)
    );
    t.oc.hold(&id);
    t.signal(1, Signal::SIGKILL);
    match tokio::time::timeout(Duration::from_secs(10), t.reports.recv())
        .await
        .unwrap()
        .unwrap()
    {
        Report::Crashed { engine, tunnels } => {
            assert_eq!(engine, Engine::Openconnect);
            assert_eq!(tunnels, [id]);
        }
        r => panic!("{r:?}"),
    }
}

fn gp_saml_login(dir: &Path, n: usize, again: bool) -> String {
    let f = dir.join(format!("login{n}"));
    let tail = if again {
        "echo 'SAML REDIRECT authentication is required via https://idp.example.com/sso' >&2; exec sleep 600\n".to_owned()
    } else {
        login_ok(dir, 99)
            .lines()
            .skip(2)
            .collect::<Vec<_>>()
            .join("\n")
    };
    format!(
        "read pw; printf '%s\\n' \"pw=$pw\" > '{f}'\n\
         printf 'Username: ' >&2; read u; printf '%s\\n' \"u=$u\" >> '{f}'\n\
         {tail}\n",
        f = f.display()
    )
}

/// Portal login that auto-picks gw2 and then hits SAML at the gateway.
fn gp_portal_to_gateway_saml(dir: &Path) -> String {
    let f = dir.join("login0");
    format!(
        "read pw; printf '%s\\n' \"pw=$pw\" > '{f}'\n\
         printf 'Username: ' >&2; read u\n\
         echo '  Alpha (gw2.example.com:8443) [priority 1]' >&2\n\
         echo 'GATEWAY: [Alpha]:Alpha' >&2\n\
         echo 'SAML REDIRECT authentication is required via https://idp.example.com/sso' >&2\n\
         exec sleep 600\n",
        f = f.display()
    )
}

/// B20: SAML at the gateway stage logs in again at the chosen gateway
/// with `--usergroup gateway:<cookie>`, cookie value on stdin line 1.
#[tokio::test]
async fn gp_saml_gateway_stage() {
    let mut t = T::new(|d| {
        vec![
            gp_portal_to_gateway_saml(d),
            gp_saml_login(d, 1, false),
            tunnel(d, 2, "tk0"),
        ]
    });
    let id = TunnelId::new(1, 7);
    t.oc.start(&id, &gp_spec(None), "tk0");
    assert!(matches!(t.event(&id).await, EngineEvent::Prompt(_)));
    t.oc.answer(&id, values(&[("username", "bob"), ("password", PASSWORD)]));
    match t.event(&id).await {
        EngineEvent::Prompt(p) => {
            assert_eq!(p.kind, PromptKind::Saml);
            assert_eq!(p.login_url.as_deref(), Some("https://idp.example.com/sso"));
        }
        e => panic!("{e:?}"),
    }
    t.oc.answer(
        &id,
        values(&[("username", "bob"), ("cookie", "prelogin-cookie=SAMLVALUE")]),
    );
    assert_eq!(t.event(&id).await, EngineEvent::TunReset);
    assert!(matches!(t.event(&id).await, EngineEvent::Configured(_)));
    assert_eq!(t.file("login1").await, "pw=SAMLVALUE\nu=bob\n");
    let seen = t.seen.lock().unwrap();
    let a = &seen.started[1].args;
    assert!(
        a.windows(2)
            .any(|w| w == ["--usergroup", "gateway:prelogin-cookie"])
    );
    assert_eq!(a.last().unwrap(), "https://gw2.example.com:8443");
    assert!(!a.iter().any(|x| x.contains("SAMLVALUE")));
}

/// B20: a second SAML request at the same stage → Unclassified, no loop.
#[tokio::test]
async fn saml_round_cap() {
    let mut t = T::new(|d| vec![gp_portal_to_gateway_saml(d), gp_saml_login(d, 1, true)]);
    let id = TunnelId::new(1, 8);
    t.oc.start(&id, &gp_spec(None), "tk0");
    assert!(matches!(t.event(&id).await, EngineEvent::Prompt(_)));
    t.oc.answer(&id, values(&[("username", "bob"), ("password", PASSWORD)]));
    assert!(matches!(t.event(&id).await, EngineEvent::Prompt(_)));
    t.oc.answer(
        &id,
        values(&[("username", "bob"), ("cookie", "prelogin-cookie=SAMLVALUE")]),
    );
    assert_eq!(
        t.event(&id).await,
        EngineEvent::Failed(FailureClass::Unclassified)
    );
    assert_eq!(t.started(), 2);
}

/// B20 + V36: Forti SAML goes straight to the tunnel with SVPNCOOKIE on
/// stdin, trusting the CA bundle (no pin); no login process.
#[tokio::test]
async fn forti_saml_skips_login() {
    let mut t = T::new(|d| vec![tunnel(d, 0, "tk0")]);
    let id = TunnelId::new(1, 9);
    let mut s = spec("forti", None, &[]);
    s.engine = Engine::Openconnect;
    s.forti_ssl = Some(FortiSsl {
        gateway: "fw.example.com:10443".into(),
        realm: Some("staff".into()),
        server_cert_sha256: None,
        client_cert: false,
        saml: true,
    });
    t.oc.start(&id, &s, "tk0");
    match t.event(&id).await {
        EngineEvent::Prompt(p) => {
            assert_eq!(p.kind, PromptKind::Saml);
            assert_eq!(
                p.login_url.as_deref(),
                Some("https://fw.example.com:10443/remote/saml/start?realm=staff")
            );
        }
        e => panic!("{e:?}"),
    }
    t.oc.answer(&id, values(&[("cookie", "SVPNCOOKIE=FORTISECRET")]));
    assert_eq!(t.event(&id).await, EngineEvent::TunReset);
    match t.event(&id).await {
        EngineEvent::Configured(p) => {
            assert_eq!(p.gateway.as_deref(), Some("fw.example.com:10443"));
        }
        e => panic!("{e:?}"),
    }
    assert_eq!(t.file("tunnel0").await, "c=SVPNCOOKIE=FORTISECRET\n");
    let seen = t.seen.lock().unwrap();
    let a = &seen.started[0].args;
    assert!(a.windows(2).any(|w| w == ["--cafile", "/etc/ssl/cert.pem"]));
    assert!(
        !a.iter()
            .any(|x| x == "--servercert" || x.contains("FORTISECRET"))
    );
    assert_eq!(a.last().unwrap(), "https://fw.example.com:10443");
}

/// V23 + B16 through the real driver: in-process reconnect keeps routes;
/// a tunnel that dies (cookie rejected) is respawned from the stored
/// answer and its fresh tun gets the plan applied again in full.
#[tokio::test]
async fn respawn_reapplies() {
    use tunnelkeeper_daemon::charon::{self, Charon};
    use tunnelkeeper_daemon::engine::EngineSet;
    use tunnelkeeper_daemon::hub::Hub;
    use tunnelkeeper_daemon::journal::Journal;
    use tunnelkeeper_daemon::openvpn::{self, Openvpn2};
    use tunnelkeeper_daemon::tunnels::Tunnels;
    use tunnelkeeper_platform::Platform;
    use tunnelkeeper_platform::fake::FakePlatform;

    let dir = tempfile::tempdir().unwrap();
    let os = FakePlatform::new();
    let (journal, _) = Journal::open(&dir.path().join("journal"), &os)
        .await
        .unwrap();
    let hub = Arc::new(Hub::new(1));
    let (events_tx, _events) = mpsc::channel(4096);
    let conn = hub
        .attach(0, events_tx, tokio::spawn(async {}).abort_handle())
        .unwrap();
    let d = dir.path();
    let seen = Arc::new(Mutex::new(Seen {
        scripts: vec![
            login_ok(d, 0),
            tunnel(d, 1, "tun0"),
            login_ok(d, 2),
            tunnel(d, 3, "tun0"),
        ]
        .into(),
        ..Seen::default()
    }));
    let fake = Arc::new(FakeOc(seen.clone()));
    let (reports_tx, reports) = mpsc::unbounded_channel();
    // Never started here: the one Tunnel is GP.
    let charon = Charon::spawn(fake.clone(), charon::Config::new(d), reports_tx.clone());
    let ovpn = Openvpn2::spawn(fake.clone(), openvpn::Config::new(d), reports_tx.clone());
    let oc = Openconnect::spawn(fake, config(), reports_tx);
    let tunnels = Tunnels::new(
        os.clone(),
        EngineSet::new(charon, ovpn, oc),
        hub.clone(),
        journal,
        || 0.0,
    )
    .await;
    tokio::spawn(tunnels.clone().run(reports));

    let id = tunnels.connect(gp_spec(None), conn).await.unwrap();
    let state = |want: TunnelState| {
        let tunnels = tunnels.clone();
        let id = id.clone();
        async move {
            for _ in 0..1500 {
                let info = tunnels.info(&id).await.unwrap();
                if info.state == want {
                    return info;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            panic!("never {want:?}: {:?}", tunnels.info(&id).await);
        }
    };
    let info = state(TunnelState::NeedsInput).await;
    tunnels
        .answer(
            conn,
            &info.prompt.expect("prompt open"),
            values(&[("username", "bob"), ("password", PASSWORD)]),
        )
        .await
        .unwrap();
    state(TunnelState::Up).await;
    let net: ipnet::IpNet = "10.1.0.0/16".parse().unwrap();
    let route = || os.state().routes.iter().find(|r| r.dest == net).cloned();
    let r = route().expect("routes applied");

    // In-process reconnect: routes held (V23), same process.
    let pid = |n: usize| seen.lock().unwrap().started[n].pid as i32;
    let kill = |n: usize, sig| {
        nix::sys::signal::kill(nix::unistd::Pid::from_raw(pid(n)), sig).unwrap();
    };
    kill(1, Signal::SIGUSR1);
    state(TunnelState::Reconnecting).await;
    assert!(route().is_some(), "V23");
    state(TunnelState::Up).await;
    assert_eq!(seen.lock().unwrap().started.len(), 2);

    // The utun dies with openconnect (macOS): the kernel drops its routes.
    os.remove_route(&r).await.unwrap();
    kill(1, Signal::SIGHUP);
    state(TunnelState::Reconnecting).await;
    // Backoff, stored answer (no prompt), new login + tunnel, full re-apply.
    state(TunnelState::Up).await;
    assert_eq!(seen.lock().unwrap().started.len(), 4);
    assert!(
        route().is_some(),
        "B16: plan applied again on the fresh tun"
    );
    tunnels.disconnect(&id).await.unwrap();
}
