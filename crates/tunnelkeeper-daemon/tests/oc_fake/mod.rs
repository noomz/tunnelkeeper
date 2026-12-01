//! Shared by the openconnect test binaries: a Spawner running queued
//! /bin/sh scripts in place of openconnect, and script builders.
#![allow(dead_code)]

use std::collections::{BTreeMap, VecDeque};
use std::ffi::OsString;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tunnelkeeper_api::wire::{AnswerValues, Engine};
use tunnelkeeper_daemon::engine_hook;
use tunnelkeeper_daemon::launcher::{Running, Spawn, Spawner, Verified};
use tunnelkeeper_daemon::openconnect::Config;
use tunnelkeeper_daemon::tunnel::ConnectSpec;
use tunnelkeeper_profile::Globalprotect;

use crate::common::spec;

pub const PASSWORD: &str = "hunter2-password";
pub const COOKIE: &str = "authcookie=SECRETCOOKIE&user=bob";
pub const FP: &str = "pin-sha256:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=";

pub struct Started {
    pub args: Vec<String>,
    pub env: Vec<(String, String)>,
    pub user: bool,
    pub pid: u32,
}

#[derive(Default)]
pub struct Seen {
    pub scripts: VecDeque<String>,
    pub started: Vec<Started>,
}

/// Runs the next queued script with /bin/sh, keeping the adapter's stdin,
/// fds (hook pipe at 3) and env.
pub struct FakeOc(pub Arc<Mutex<Seen>>);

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

pub fn values(pairs: &[(&str, &str)]) -> AnswerValues {
    AnswerValues(
        pairs
            .iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect::<BTreeMap<_, _>>(),
    )
}

pub fn config() -> Config {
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

pub fn gp_spec(gateway: Option<&str>) -> ConnectSpec {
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
pub fn frame(reason: &str, tun: &str) -> String {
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
pub fn login_ok(dir: &Path, n: usize) -> String {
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
pub fn tunnel(dir: &Path, n: usize, tun: &str) -> String {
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
