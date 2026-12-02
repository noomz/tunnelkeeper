//! Gateway fake: the bundled openvpn in server mode on an lo0 alias. The
//! server's tun is `--ifconfig-noexec --route-noexec`: it leaves nothing on
//! the host but a utun, gone with the process.

use std::fs;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::time::Duration;

use tunnelkeeper_l1::cmd::{eventually, quiet, run};

use crate::daemon::engines;
use crate::lab::GATEWAY;

pub struct Openvpn {
    child: Child,
    pub dir: PathBuf,
}

const AUTH: &str = r#"#!/bin/sh
d=$(dirname "$0")
user=$(sed -n 1p "$1")
pass=$(sed -n 2p "$1")
echo "$user" >> "$d/attempts"
if [ -e "$d/reject-next" ]; then
  rm -f "$d/reject-next"
  exit 1
fi
[ "$user" = "$(sed -n 1p "$d/creds")" ] && [ "$pass" = "$(sed -n 2p "$d/creds")" ]
"#;

impl Openvpn {
    pub fn start(user: &str, pass: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("tk-l2-ovpn-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let p = |f: &str| dir.join(f).to_str().unwrap().to_owned();
        // RSA: LibreSSL (/usr/bin/openssl) writes explicit EC parameters, which OpenSSL refuses.
        let key = ["-newkey", "rsa:2048", "-nodes"];
        let mut ca: Vec<&str> = vec!["req", "-x509"];
        ca.extend(key);
        let (cak, cac, sk, csr, crt, ext) = (
            p("ca.key"),
            p("ca.crt"),
            p("server.key"),
            p("server.csr"),
            p("server.crt"),
            p("ext"),
        );
        ca.extend([
            "-keyout",
            &cak,
            "-out",
            &cac,
            "-days",
            "2",
            "-subj",
            "/CN=tk-l2-ca",
        ]);
        run("openssl", &ca);
        let mut req: Vec<&str> = vec!["req"];
        req.extend(key);
        req.extend(["-keyout", &sk, "-out", &csr, "-subj", "/CN=server"]);
        run("openssl", &req);
        fs::write(
            &ext,
            "basicConstraints=CA:FALSE\nkeyUsage=digitalSignature\nextendedKeyUsage=serverAuth\n",
        )
        .unwrap();
        run(
            "openssl",
            &[
                "x509",
                "-req",
                "-in",
                &csr,
                "-CA",
                &cac,
                "-CAkey",
                &cak,
                "-CAcreateserial",
                "-out",
                &crt,
                "-days",
                "2",
                "-extfile",
                &ext,
            ],
        );
        fs::write(dir.join("creds"), format!("{user}\n{pass}\n")).unwrap();
        fs::write(dir.join("attempts"), "").unwrap();
        fs::write(dir.join("auth.sh"), AUTH).unwrap();
        run("chmod", &["755", &p("auth.sh")]);
        let conf = p("server.conf");
        let log = p("server.log");
        fs::write(
            &conf,
            format!(
                "dev tun\ntopology subnet\nserver 10.8.0.0 255.255.255.0\nproto udp\nlocal {GATEWAY}\n\
                 port 1194\ndisable-dco\nifconfig-noexec\nroute-noexec\nca {cac}\ncert {crt}\nkey {sk}\n\
                 dh none\nverify-client-cert none\nusername-as-common-name\nscript-security 2\n\
                 auth-user-pass-verify {} via-file\npush \"route 10.9.0.0 255.255.255.0\"\n\
                 push \"dhcp-option DNS 10.8.0.53\"\npush \"dhcp-option DOMAIN corp.test\"\nkeepalive 2 6\nverb 3\n",
                p("auth.sh")
            ),
        )
        .unwrap();
        let out = fs::File::create(&log).unwrap();
        let child = Command::new(engines().join("openvpn"))
            .args(["--config", &conf])
            .stdout(Stdio::from(out.try_clone().unwrap()))
            .stderr(Stdio::from(out))
            .spawn()
            .expect("openvpn server");
        let s = Self { child, dir };
        eventually("openvpn server up", Duration::from_secs(20), || {
            s.log().contains("Initialization Sequence Completed")
        });
        s
    }

    pub fn log(&self) -> String {
        fs::read_to_string(self.dir.join("server.log")).unwrap_or_default()
    }

    pub fn ca(&self) -> String {
        fs::read_to_string(self.dir.join("ca.crt")).unwrap()
    }

    pub fn attempts(&self) -> usize {
        fs::read_to_string(self.dir.join("attempts"))
            .unwrap()
            .lines()
            .count()
    }

    pub fn reject_next(&self) {
        fs::write(self.dir.join("reject-next"), "").unwrap();
    }

    /// Frozen (false) or running (true): the client sees a transport
    /// failure while its own links and routes stay as they are.
    pub fn reachable(&self, up: bool) {
        let sig = if up { "-CONT" } else { "-STOP" };
        run("kill", &[sig, &self.child.id().to_string()]);
    }
}

impl Drop for Openvpn {
    fn drop(&mut self) {
        if std::thread::panicking() {
            eprintln!("--- openvpn server.log ---\n{}", self.log());
        }
        quiet("kill", &["-CONT", &self.child.id().to_string()]);
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = fs::remove_dir_all(&self.dir);
    }
}
