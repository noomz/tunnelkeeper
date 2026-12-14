//! T25 item 9: the real openconnect adapter against openconnect 9.21 and
//! its tests/fake-gp-server.py. Manual (root: the login drops to nobody):
//! TK_PROBE_OC, TK_PROBE_LIB (LD_LIBRARY_PATH), TK_PROBE_URL
//! (https://127.0.0.1:8443), TK_PROBE_PIN (SPKI SHA-256 hex of the fake's
//! cert), TK_PROBE_EXE (tunnelkeeper, for engine-hook), TK_PROBE_TUN,
//! TK_PROBE_FORTI_URL (fake-fortinet-server.py, same cert).
//! The fake keeps its Flask session inside one openconnect process, so its
//! gateway getconfig refuses our separate tunnel process: the tunnel step is
//! only observed.
#![forbid(unsafe_code)]

mod common;
#[path = "oc_fake/mod.rs"]
mod oc_fake;

use std::process::Command;
use std::sync::Arc;
use std::time::Duration;

use oc_fake::values;
use tokio::sync::mpsc;
use tunnelkeeper_api::wire::{Engine, PromptKind, TunnelId};
use tunnelkeeper_daemon::engine::{EngineEvent, FailureClass, Report};
use tunnelkeeper_daemon::launcher::{RunAs, Running, Spawn, Spawner, Verified};
use tunnelkeeper_daemon::openconnect::{Config, Openconnect};
use tunnelkeeper_profile::Globalprotect;

struct Real {
    bin: String,
    lib: String,
}

impl Spawner for Real {
    fn spawn(&self, engine: Engine, mut spawn: Spawn) -> Result<Running, String> {
        let args: Vec<String> = spawn
            .args
            .iter()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();
        eprintln!("SPAWN user={:?} {args:?}", spawn.user);
        spawn
            .env
            .push(("LD_LIBRARY_PATH".into(), self.lib.clone().into()));
        Verified::unchecked(engine, &self.bin)
            .spawn(spawn)
            .map_err(|e| e.to_string())
    }
}

fn env(k: &str) -> String {
    std::env::var(k).unwrap_or_else(|_| panic!("{k} unset"))
}

fn configure(url: &str, form: &[&str]) {
    let mut c = Command::new("curl");
    c.args(["-sk", &format!("{url}/CONFIGURE"), "-d", ""]);
    for f in form {
        c.args(["-d", f]);
    }
    assert!(c.status().unwrap().success());
}

/// The fake IdP: open the SAML page, submit it, return the cookie header.
fn saml_login(login_url: &str, cookie_name: &str) -> String {
    let page = Command::new("curl")
        .args(["-sk", login_url])
        .output()
        .unwrap();
    let page = String::from_utf8(page.stdout).unwrap();
    let grab = |name: &str| -> String {
        let pat = format!("name=\"{name}\" value=\"");
        let i = page
            .find(&pat)
            .unwrap_or_else(|| panic!("{name} in {page}"))
            + pat.len();
        page[i..].split('"').next().unwrap().to_owned()
    };
    let action = {
        let i = page.find("action=\"").unwrap() + 8;
        page[i..].split('"').next().unwrap().to_owned()
    };
    let out = Command::new("curl")
        .args(["-sk", "-D", "-", "-o", "/dev/null", &action])
        .args(["-d", "username=bob", "-d", "password=x"])
        .args(["-d", &format!("token={}", grab("token"))])
        .args(["-d", &format!("ifname={}", grab("ifname"))])
        .output()
        .unwrap();
    let headers = String::from_utf8(out.stdout).unwrap();
    let line = headers
        .lines()
        .find(|l| {
            l.to_ascii_lowercase()
                .starts_with(&format!("{cookie_name}:"))
        })
        .unwrap_or_else(|| panic!("no {cookie_name} in {headers}"));
    format!("{cookie_name}={}", line.split_once(':').unwrap().1.trim())
}

struct Probe {
    oc: Openconnect,
    rx: mpsc::UnboundedReceiver<Report>,
}

impl Probe {
    async fn next(&mut self) -> Report {
        tokio::time::timeout(Duration::from_secs(30), self.rx.recv())
            .await
            .expect("report in 30 s")
            .unwrap()
    }

    /// Runs one Tunnel, answering prompts with `answer`, until it ends
    /// (failed, crashed, or configured). Returns every event seen.
    async fn run(
        &mut self,
        id: &TunnelId,
        gp: Globalprotect,
        answer: impl FnMut(&tunnelkeeper_daemon::engine::PromptRequest) -> Vec<(&'static str, String)>,
    ) -> Vec<String> {
        let mut s = common::spec("probe", None, &[]);
        s.engine = Engine::Openconnect;
        s.globalprotect = Some(gp);
        self.run_spec(id, s, answer).await
    }

    async fn run_spec(
        &mut self,
        id: &TunnelId,
        s: tunnelkeeper_daemon::tunnel::ConnectSpec,
        mut answer: impl FnMut(
            &tunnelkeeper_daemon::engine::PromptRequest,
        ) -> Vec<(&'static str, String)>,
    ) -> Vec<String> {
        self.oc.start(id, &s, &env("TK_PROBE_TUN"));
        let mut seen = Vec::new();
        loop {
            let r = self.next().await;
            eprintln!("REPORT {r:?}");
            seen.push(format!("{r:?}"));
            match r {
                Report::Tunnel {
                    event: EngineEvent::Prompt(p),
                    ..
                } => {
                    let a = answer(&p);
                    let pairs: Vec<(&str, &str)> =
                        a.iter().map(|(k, v)| (*k, v.as_str())).collect();
                    self.oc.answer(id, values(&pairs));
                }
                Report::Tunnel {
                    event: EngineEvent::TunReset,
                    ..
                } => {}
                _ => break,
            }
        }
        // Let the tunnel step finish (observed only), then stop.
        while let Ok(Some(r)) = tokio::time::timeout(Duration::from_secs(5), self.rx.recv()).await {
            eprintln!("REPORT {r:?}");
            seen.push(format!("{r:?}"));
        }
        self.oc.stop(id);
        tokio::time::sleep(Duration::from_secs(1)).await;
        seen
    }
}

fn password(p: &tunnelkeeper_daemon::engine::PromptRequest) -> Vec<(&'static str, String)> {
    match p.kind {
        PromptKind::Password => vec![("username", "test".into()), ("password", "test".into())],
        PromptKind::Otp => vec![("otp", "123456".into())],
        k => panic!("unexpected prompt {k:?}"),
    }
}

fn logged_in(seen: &[String]) -> bool {
    !seen.iter().any(|s| {
        s.contains("Failed(Auth)")
            || s.contains("Failed(Unclassified)")
            || s.contains("Failed(UnsupportedInput)")
    }) && seen
        .iter()
        .any(|s| s.contains("TunReset") || s.contains("Crashed") || s.contains("Failed(Transport)"))
}

#[tokio::test]
#[ignore = "manual: root + openconnect 9.21 + fake-gp-server.py"]
async fn probe_fake_gp_server() {
    let _ = tracing_subscriber::fmt()
        .with_max_level(tracing::Level::DEBUG)
        .with_ansi(false)
        .with_writer(std::io::stderr)
        .try_init();
    let url = env("TK_PROBE_URL");
    let pin = env("TK_PROBE_PIN");
    let (tx, rx) = mpsc::unbounded_channel();
    let config = Config {
        login_as: RunAs::nobody(),
        exe: env("TK_PROBE_EXE").into(),
        ..Config::new()
    };
    let oc = Openconnect::spawn(
        Arc::new(Real {
            bin: env("TK_PROBE_OC"),
            lib: env("TK_PROBE_LIB"),
        }),
        config,
        tx,
    );
    let mut p = Probe { oc, rx };
    let gp = |gateway: Option<&str>| Globalprotect {
        portal: format!("{url}/portal"),
        gateway: gateway.map(Into::into),
        hip: false,
        server_cert_sha256: Some(pin.clone()),
        client_cert: false,
    };
    let mut results = Vec::new();
    let mut check = |name: &str, ok: bool, seen: &[String]| {
        eprintln!("=== {name}: {}", if ok { "PASS" } else { "FAIL" });
        results.push((name.to_owned(), ok, seen.join("\n")));
    };

    configure(&url, &[]);
    let s = p.run(&TunnelId::new(9, 1), gp(None), password).await;
    check("password login", logged_in(&s), &s);

    let s = p
        .run(&TunnelId::new(9, 2), gp(None), |_| {
            vec![("username", "test".into()), ("password", "".into())]
        })
        .await;
    check(
        "empty password → Auth",
        s.iter().any(|x| x.contains("Failed(Auth)")),
        &s,
    );

    configure(&url, &["gateways=foo,bar,baz"]);
    let s = p.run(&TunnelId::new(9, 3), gp(None), password).await;
    check("gateway select, no pin", logged_in(&s), &s);
    let s = p
        .run(&TunnelId::new(9, 4), gp(Some("127.0.0.1:8443")), password)
        .await;
    check("gateway select, pin", logged_in(&s), &s);
    let s = p
        .run(&TunnelId::new(9, 5), gp(Some("gw9.example.com")), password)
        .await;
    check(
        "gateway pin not offered → Unclassified",
        s.iter().any(|x| x.contains("Failed(Unclassified)")),
        &s,
    );

    configure(&url, &["gw_2fa=xml"]);
    let s = p.run(&TunnelId::new(9, 6), gp(None), password).await;
    check(
        "gateway XML 2FA → OTP prompt",
        logged_in(&s)
            && s.iter()
                .any(|x| x.contains("kind: Otp") && x.contains("XML 2FA challenge")),
        &s,
    );

    configure(
        &url,
        &["portal_2fa=xml", "portal_cookie=portal-userauthcookie"],
    );
    let s = p.run(&TunnelId::new(9, 7), gp(None), password).await;
    check(
        "portal XML 2FA + portal cookie → OTP once",
        logged_in(&s) && s.iter().filter(|x| x.contains("kind: Otp")).count() == 1,
        &s,
    );

    configure(
        &url,
        &[
            "portal_saml=prelogin-cookie",
            "portal_cookie=portal-userauthcookie",
        ],
    );
    let s = p
        .run(&TunnelId::new(9, 8), gp(None), |r| match r.kind {
            PromptKind::Password => vec![("username", "test".into()), ("password", "test".into())],
            PromptKind::Saml => vec![
                ("username", "bob".into()),
                (
                    "cookie",
                    saml_login(r.login_url.as_deref().unwrap(), "prelogin-cookie"),
                ),
            ],
            k => panic!("{k:?}"),
        })
        .await;
    check(
        "portal SAML",
        logged_in(&s) && s.iter().any(|x| x.contains("kind: Saml")),
        &s,
    );

    // Gateway-stage SAML is not reachable with this fake: after the portal,
    // openconnect replays the portal form at the gateway with no prelogin
    // (blind retry) and the fake gateway takes any password; only a rejected
    // replay leads to the gateway prelogin + SAML. L0 gp_saml_gateway_stage.

    // Forti (fake-fortinet-server.py at TK_PROBE_FORTI_URL).
    let furl = env("TK_PROBE_FORTI_URL");
    let forti = |realm: Option<&str>| {
        let mut s = common::spec("probe-forti", None, &[]);
        s.engine = Engine::Openconnect;
        s.forti_ssl = Some(tunnelkeeper_profile::FortiSsl {
            gateway: furl.clone(),
            realm: realm.map(Into::into),
            server_cert_sha256: Some(pin.clone()),
            client_cert: false,
            saml: false,
            saml_browser: false,
        });
        s
    };
    configure(&furl, &[]);
    let s = p
        .run_spec(&TunnelId::new(9, 20), forti(None), password)
        .await;
    check("forti password login", logged_in(&s), &s);
    let s = p
        .run_spec(&TunnelId::new(9, 21), forti(Some("fakeRealm")), password)
        .await;
    check("forti realm login", logged_in(&s), &s);
    configure(&furl, &["want_2fa=1", "type_2fa=tokeninfo"]);
    let s = p
        .run_spec(&TunnelId::new(9, 22), forti(None), password)
        .await;
    check(
        "forti tokeninfo 2FA → OTP",
        logged_in(&s) && s.iter().filter(|x| x.contains("kind: Otp")).count() == 1,
        &s,
    );
    configure(&furl, &["want_2fa=2", "type_2fa=tokeninfo"]);
    let s = p
        .run_spec(&TunnelId::new(9, 23), forti(None), password)
        .await;
    check(
        "forti 2 rounds of 2FA → 2 OTP prompts",
        logged_in(&s) && s.iter().filter(|x| x.contains("kind: Otp")).count() == 2,
        &s,
    );
    configure(&furl, &["want_2fa=1", "type_2fa=html"]);
    let s = p
        .run_spec(&TunnelId::new(9, 24), forti(None), password)
        .await;
    check(
        "forti HTML 2FA → OTP",
        logged_in(&s) && s.iter().any(|x| x.contains("kind: Otp")),
        &s,
    );
    configure(&furl, &[]);

    configure(&url, &[]);
    eprintln!("\n===== SUMMARY");
    for (n, ok, _) in &results {
        eprintln!("{} {n}", if *ok { "PASS" } else { "FAIL" });
    }
    let _ = FailureClass::Transport;
    assert!(results.iter().all(|r| r.1));
}
