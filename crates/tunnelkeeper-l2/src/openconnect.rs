//! Gateway fakes: openconnect's own fake GP + Fortinet servers (kit's
//! `fakes/`, `python/`, `pylib/`) at the lo0 alias. Auth only: the fake keeps
//! its session in one openconnect process, so the tunnel never comes up.
//!
//! Keys A and B; certs A1 + A2 (same key A) and B1:
//! 8443 GP on A1, 8444 GP on A2, 8445 GP on B1, 9443 Fortinet on A1.

use std::fs;
use std::net::TcpStream;
use std::os::unix::process::CommandExt;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::time::Duration;

use tunnelkeeper_l1::cmd::{eventually, quiet, run};

use crate::daemon::kit;
use crate::lab::GATEWAY;

pub struct Openconnect {
    children: Vec<Child>,
    pub dir: PathBuf,
}

const SERVERS: [(&str, u16, &str, &str); 4] = [
    ("gp", 8443, "a1", "a"),
    ("gp", 8444, "a2", "a"),
    ("gp", 8445, "b1", "b"),
    ("fortinet", 9443, "a1", "a"),
];

impl Openconnect {
    pub fn start() -> Self {
        let dir = std::env::temp_dir().join(format!("tk-l2-oc-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let p = |f: &str| dir.join(f).to_str().unwrap().to_owned();
        for k in ["a", "b"] {
            run(
                "openssl",
                &["genrsa", "-out", &p(&format!("{k}.key")), "2048"],
            );
        }
        fs::write(
            dir.join("cnf"),
            format!(
                "[req]\ndistinguished_name=dn\nx509_extensions=ext\nprompt=no\n[dn]\nCN=gw.l2.test\n\
                 [ext]\nsubjectAltName=IP:{GATEWAY}\n"
            ),
        )
        .unwrap();
        for (cert, key, days) in [("a1", "a", "2"), ("a2", "a", "3"), ("b1", "b", "2")] {
            run(
                "openssl",
                &[
                    "req",
                    "-x509",
                    "-new",
                    "-key",
                    &p(&format!("{key}.key")),
                    "-out",
                    &p(&format!("{cert}.crt")),
                    "-days",
                    days,
                    "-config",
                    &p("cnf"),
                ],
            );
        }
        run(
            "openssl",
            &[
                "rsa",
                "-in",
                &p("a.key"),
                "-pubout",
                "-outform",
                "DER",
                "-out",
                &p("a.spki"),
            ],
        );
        let python = fs::read_dir(kit().join("python"))
            .unwrap()
            .flatten()
            .map(|e| e.path().join("bin/python3.13"))
            .find(|p| p.exists())
            .expect("kit python");
        let children = SERVERS
            .into_iter()
            .map(|(kind, port, cert, key)| {
                let log = fs::File::create(dir.join(format!("{kind}-{port}.log"))).unwrap();
                Command::new(&python)
                    .env("PYTHONPATH", kit().join("pylib"))
                    .arg(kit().join(format!("fakes/fake-{kind}-server.py")))
                    .args([GATEWAY, &port.to_string()])
                    .args([p(&format!("{cert}.crt")), p(&format!("{key}.key"))])
                    // Flask's debug reloader forks: kill the group, not the parent.
                    .process_group(0)
                    .stdout(Stdio::from(log.try_clone().unwrap()))
                    .stderr(Stdio::from(log))
                    .spawn()
                    .expect("fake server")
            })
            .collect();
        let s = Self { children, dir };
        for (kind, port, ..) in SERVERS {
            eventually(
                &format!("{kind} on {port}:\n{}", s.log(kind, port)),
                Duration::from_secs(20),
                || TcpStream::connect((GATEWAY, port)).is_ok(),
            );
        }
        s
    }

    pub fn log(&self, kind: &str, port: u16) -> String {
        fs::read_to_string(self.dir.join(format!("{kind}-{port}.log"))).unwrap_or_default()
    }

    /// SPKI SHA-256 of key A.
    pub fn pin_a(&self) -> String {
        let spki = self.dir.join("a.spki");
        run("shasum", &["-a", "256", spki.to_str().unwrap()])
            .split_whitespace()
            .next()
            .unwrap()
            .to_owned()
    }
}

impl Drop for Openconnect {
    fn drop(&mut self) {
        if std::thread::panicking() {
            for (kind, port, ..) in SERVERS {
                eprintln!("--- {kind}-{port}.log ---\n{}", self.log(kind, port));
            }
        }
        for c in &mut self.children {
            quiet("kill", &["-9", "--", &format!("-{}", c.id())]);
            let _ = c.wait();
        }
        let _ = fs::remove_dir_all(&self.dir);
    }
}
