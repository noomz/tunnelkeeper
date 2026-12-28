//! DNS per link (§C.arch T19). systemd-resolved over D-Bus when it runs;
//! without it a Full tunnel falls back to resolvconf (never systemd's
//! resolvectl link of that name), then to writing
//! `/etc/resolv.conf` in place (only when no one else owns it). Split DNS
//! needs resolved: the fallbacks have no per-domain routing.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use crate::{DnsConfig, DnsScope, PlatformError};

type Result<T> = std::result::Result<T, PlatformError>;

const RESOLVED: &str = "org.freedesktop.resolve1";
const RESOLVED_PATH: &str = "/org/freedesktop/resolve1";
const RESOLVED_MANAGER: &str = "org.freedesktop.resolve1.Manager";
const NO_SUCH_LINK: &str = "org.freedesktop.resolve1.NoSuchLink";
const NETWORK_MANAGER: &str = "org.freedesktop.NetworkManager";
/// Fixed locations only, never PATH.
const RESOLVCONF: [&str; 3] = [
    "/usr/sbin/resolvconf",
    "/sbin/resolvconf",
    "/usr/bin/resolvconf",
];

/// Where the fallbacks write: `/etc/resolv.conf`, and the state dir that
/// keeps what a later start needs to revert them (V1).
#[derive(Debug, Clone)]
pub(crate) struct Paths {
    pub resolv_conf: PathBuf,
    pub state_dir: PathBuf,
}

impl Paths {
    /// Original `resolv.conf`, saved before the first edit.
    fn backup(&self, iface: &str) -> PathBuf {
        self.state_dir.join(format!("dns-{iface}.resolv.conf"))
    }

    /// Last content we wrote to `resolv.conf`, to detect external edits/replacements on clear.
    fn applied(&self, iface: &str) -> PathBuf {
        self.state_dir.join(format!("dns-{iface}.applied"))
    }

    /// Present while a resolvconf record of ours may exist.
    fn marker(&self, iface: &str) -> PathBuf {
        self.state_dir.join(format!("dns-{iface}.resolvconf"))
    }
}

/// Arguments of `SetLinkDNS`, `SetLinkDomains`, `SetLinkDefaultRoute`.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct LinkArgs {
    pub servers: Vec<(i32, Vec<u8>)>,
    pub domains: Vec<(String, bool)>,
    pub default_route: bool,
}

/// Full: `~.` + default route. Split: routing-only match-domains, never default.
pub(crate) fn link_args(dns: &DnsConfig) -> LinkArgs {
    let servers = dns
        .servers
        .iter()
        .map(|ip| match ip {
            IpAddr::V4(a) => (libc::AF_INET, a.octets().to_vec()),
            IpAddr::V6(a) => (libc::AF_INET6, a.octets().to_vec()),
        })
        .collect();
    let (domains, default_route) = match &dns.scope {
        DnsScope::Primary => (vec![(".".to_owned(), true)], true),
        DnsScope::Match { domains } => (
            domains
                .iter()
                .map(|d| (d.trim_end_matches('.').to_owned(), true))
                .collect(),
            false,
        ),
    };
    LinkArgs {
        servers,
        domains,
        default_route,
    }
}

const SYSTEM_BUS: &str = "/run/dbus/system_bus_socket";

/// None only when the host has no system bus; a bus that is there but
/// fails is an error, never a silent "resolved absent".
async fn system_bus() -> Result<Option<zbus::Connection>> {
    if std::env::var_os("DBUS_SYSTEM_BUS_ADDRESS").is_none() && !Path::new(SYSTEM_BUS).exists() {
        return Ok(None);
    }
    zbus::Connection::system()
        .await
        .map(Some)
        .map_err(|e| PlatformError::Os(format!("system bus: {e}")))
}

async fn has_owner(bus: &zbus::Connection, name: &str) -> Result<bool> {
    let fail = |e: zbus::Error| PlatformError::Os(format!("system bus NameHasOwner {name}: {e}"));
    bus.call_method(
        Some("org.freedesktop.DBus"),
        "/org/freedesktop/DBus",
        Some("org.freedesktop.DBus"),
        "NameHasOwner",
        &(name,),
    )
    .await
    .map_err(fail)?
    .body()
    .deserialize::<bool>()
    .map_err(fail)
}

async fn resolved<B>(bus: &zbus::Connection, method: &str, body: &B) -> zbus::Result<()>
where
    B: serde::Serialize + zbus::zvariant::DynamicType,
{
    bus.call_method(
        Some(RESOLVED),
        RESOLVED_PATH,
        Some(RESOLVED_MANAGER),
        method,
        body,
    )
    .await
    .map(|_| ())
}

fn dbus_err(what: &str, e: &zbus::Error) -> PlatformError {
    PlatformError::Os(format!("resolved {what}: {e}"))
}

async fn resolved_set(bus: &zbus::Connection, ifindex: i32, args: LinkArgs) -> Result<()> {
    let r = async {
        resolved(bus, "SetLinkDNS", &(ifindex, args.servers))
            .await
            .map_err(|e| dbus_err("SetLinkDNS", &e))?;
        resolved(bus, "SetLinkDomains", &(ifindex, args.domains))
            .await
            .map_err(|e| dbus_err("SetLinkDomains", &e))?;
        resolved(bus, "SetLinkDefaultRoute", &(ifindex, args.default_route))
            .await
            .map_err(|e| dbus_err("SetLinkDefaultRoute", &e))
    }
    .await;
    if r.is_err() {
        let _ = resolved_revert(bus, ifindex).await;
    }
    r
}

/// `RevertLink`; a link resolved no longer knows is Ok.
async fn resolved_revert(bus: &zbus::Connection, ifindex: i32) -> Result<()> {
    match resolved(bus, "RevertLink", &(ifindex,)).await {
        Err(zbus::Error::MethodError(name, _, _)) if name.as_str() == NO_SUCH_LINK => Ok(()),
        Err(e) => Err(dbus_err("RevertLink", &e)),
        Ok(()) => Ok(()),
    }
}

pub(crate) async fn set(paths: &Paths, dns: &DnsConfig, ifindex: u32) -> Result<()> {
    let bus = system_bus().await?;
    if let Some(bus) = &bus
        && has_owner(bus, RESOLVED).await?
    {
        return resolved_set(bus, ifindex as i32, link_args(dns)).await;
    }
    if !matches!(dns.scope, DnsScope::Primary) {
        return Err(PlatformError::Unsupported(
            "split DNS needs systemd-resolved".into(),
        ));
    }
    if let Some(rc) = resolvconf() {
        return resolvconf_set(&rc, paths, &dns.iface, &dns.servers);
    }
    let nm = match &bus {
        Some(bus) => has_owner(bus, NETWORK_MANAGER).await?,
        None => false,
    };
    file_set(paths, &dns.iface, &dns.servers, nm)
}

/// Undoes whichever backend set it, so a revert after a reboot works even
/// when the backends on hand changed.
pub(crate) async fn clear(paths: &Paths, iface: &str, ifindex: Option<u32>) -> Result<()> {
    let mut first = Ok(());
    if let Some(i) = ifindex {
        first = match system_bus().await {
            Ok(Some(bus)) => match has_owner(&bus, RESOLVED).await {
                Ok(true) => resolved_revert(&bus, i as i32).await,
                Ok(false) => Ok(()),
                Err(e) => Err(e),
            },
            Ok(None) => Ok(()),
            Err(e) => Err(e),
        };
    }
    for r in [resolvconf_clear(paths, iface), file_clear(paths, iface)] {
        if first.is_ok() {
            first = r;
        }
    }
    first
}

fn resolvconf() -> Option<PathBuf> {
    first_resolvconf(&RESOLVCONF.map(Path::new))
}

/// systemd's `resolvconf` is a link to `resolvectl`, which only talks to
/// resolved: here resolved does not run (resolved installed but stopped),
/// so it is no resolvconf.
fn first_resolvconf(candidates: &[&Path]) -> Option<PathBuf> {
    candidates
        .iter()
        .filter(|p| p.exists())
        .find(|p| {
            fs::canonicalize(p)
                .map(|c| c.file_name() != Some("resolvectl".as_ref()))
                .unwrap_or(false)
        })
        .map(|p| p.to_path_buf())
}

fn record(iface: &str) -> String {
    format!("tunnelkeeper-{iface}")
}

fn io_err(what: &str, path: &Path, e: &io::Error) -> PlatformError {
    PlatformError::Os(format!("{what} {}: {e}", path.display()))
}

fn run_resolvconf(rc: &Path, args: &[&str], stdin: &str) -> io::Result<()> {
    let mut child = Command::new(rc)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    // It may exit before it reads: its own reason says more than our EPIPE.
    let written = child
        .stdin
        .take()
        .expect("piped stdin")
        .write_all(stdin.as_bytes());
    let out = child.wait_with_output()?;
    if out.status.success() {
        written
    } else {
        let stdout = String::from_utf8_lossy(&out.stdout);
        let stderr = String::from_utf8_lossy(&out.stderr);
        let detail: Vec<&str> = [stdout.trim(), stderr.trim()]
            .into_iter()
            .filter(|s| !s.is_empty())
            .collect();
        let msg = if detail.is_empty() {
            out.status.to_string()
        } else {
            format!("{} {}", out.status, detail.join("; "))
        };
        Err(io::Error::other(msg))
    }
}

fn is_openresolv(rc: &Path) -> bool {
    Command::new(rc)
        .arg("--version")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .output()
        .is_ok_and(|o| {
            o.status.success() && String::from_utf8_lossy(&o.stdout).contains("openresolv")
        })
}

fn nameservers(servers: &[IpAddr]) -> String {
    servers
        .iter()
        .map(|s| format!("nameserver {s}\n"))
        .collect()
}

fn resolvconf_set(rc: &Path, paths: &Paths, iface: &str, servers: &[IpAddr]) -> Result<()> {
    let marker = paths.marker(iface);
    // Marker first: a crash after `-a` still reverts at next start.
    File::create(&marker)
        .and_then(|f| f.sync_all())
        .map_err(|e| io_err("write", &marker, &e))?;
    let rec = record(iface);
    // openresolv needs `-x` to make the Tunnel's nameserver exclusive (no LAN resolver leak);
    // Debian resolvconf rejects `-x` (exit 99) and already orders `tun*` first via interface-order.
    let args: &[&str] = if is_openresolv(rc) {
        &["-x", "-a", &rec]
    } else {
        &["-a", &rec]
    };
    run_resolvconf(rc, args, &nameservers(servers)).map_err(|e| {
        let _ = fs::remove_file(&marker);
        // openresolv writes $KEYDIR/$key and $EXCLUSIVEDIR/$key before running libc; clean them up.
        let _ = run_resolvconf(rc, &["-d", &rec], "");
        if e.to_string().contains("signature mismatch") {
            PlatformError::Os(format!(
                "dns: openresolv refused to update {} (signature mismatch): missing '# Generated by resolvconf' signature line (run 'resolvconf -u' to update)",
                paths.resolv_conf.display()
            ))
        } else {
            io_err("resolvconf -a", rc, &e)
        }
    })
}

fn resolvconf_clear(paths: &Paths, iface: &str) -> Result<()> {
    resolvconf_clear_with(resolvconf().as_deref(), paths, iface)
}

fn resolvconf_clear_with(rc: Option<&Path>, paths: &Paths, iface: &str) -> Result<()> {
    let marker = paths.marker(iface);
    if !marker.exists() {
        return Ok(());
    }
    if let Some(rc) = rc {
        run_resolvconf(rc, &["-d", &record(iface)], "")
            .map_err(|e| io_err("resolvconf -d", rc, &e))?;
    }
    fs::remove_file(&marker).map_err(|e| io_err("remove", &marker, &e))
}

/// Who manages `resolv.conf`, if anyone: then we never write it.
pub(crate) fn owner(symlink: bool, content: &str, nm_running: bool) -> Option<&'static str> {
    if symlink {
        Some("a symlink (systemd-resolved, NetworkManager or resolvconf)")
    } else if content.contains("Generated by NetworkManager") {
        Some("NetworkManager")
    } else if nm_running {
        Some("NetworkManager (running)")
    } else {
        None
    }
}

fn marker_prefix(iface: &str) -> String {
    format!("# tunnelkeeper: DNS of {iface};")
}

/// Our servers first-and-only; the original's `options` lines kept.
pub(crate) fn render(original: &str, iface: &str, servers: &[IpAddr]) -> String {
    let mut out = format!(
        "{} the original comes back when it disconnects.\n",
        marker_prefix(iface)
    );
    out.push_str(&nameservers(servers));
    for line in original.lines() {
        if line.trim_start().starts_with("options") {
            out.push_str(line);
            out.push('\n');
        }
    }
    out
}

/// Write in place so permissions/ownership stay intact and unrelated files in `/etc` are untouched.
fn write_in_place(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let mut f = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .open(path)?;
    f.write_all(bytes)?;
    f.sync_all()
}

/// tmp + fsync + rename + dir fsync, in the state dir.
fn write_atomic(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let tmp = path.with_extension("tmp");
    let mut f = File::create(&tmp)?;
    f.write_all(bytes)?;
    f.sync_all()?;
    fs::rename(&tmp, path)?;
    File::open(path.parent().unwrap_or(Path::new(".")))?.sync_all()
}

fn remove_optional(path: &Path) -> Result<()> {
    match fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(io_err("remove", path, &e)),
    }
}

pub(crate) fn file_set(
    paths: &Paths,
    iface: &str,
    servers: &[IpAddr],
    nm_running: bool,
) -> Result<()> {
    let conf = &paths.resolv_conf;
    let symlink = fs::symlink_metadata(conf).is_ok_and(|m| m.file_type().is_symlink());
    let current = fs::read_to_string(conf).unwrap_or_default();
    let backup = paths.backup(iface);
    let applied = paths.applied(iface);
    // A replace keeps the first original, not our own earlier write.
    let original = match fs::read_to_string(&backup) {
        Ok(saved) => {
            if (symlink || !current.contains(&marker_prefix(iface)))
                && let Some(who) = owner(symlink, &current, nm_running)
            {
                return Err(PlatformError::Os(format!(
                    "dns: {} is managed by {who}; install systemd-resolved",
                    conf.display()
                )));
            }
            saved
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            if let Some(who) = owner(symlink, &current, nm_running) {
                return Err(PlatformError::Os(format!(
                    "dns: {} is managed by {who}; install systemd-resolved",
                    conf.display()
                )));
            }
            write_atomic(&backup, current.as_bytes()).map_err(|e| io_err("write", &backup, &e))?;
            current
        }
        Err(e) => return Err(io_err("read", &backup, &e)),
    };
    let rendered = render(&original, iface, servers);
    write_atomic(&applied, rendered.as_bytes()).map_err(|e| io_err("write", &applied, &e))?;
    write_in_place(conf, rendered.as_bytes()).map_err(|e| io_err("write", conf, &e))
}

pub(crate) fn file_clear(paths: &Paths, iface: &str) -> Result<()> {
    let backup = paths.backup(iface);
    let applied = paths.applied(iface);
    let original = match fs::read(&backup) {
        Ok(bytes) => bytes,
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            return remove_optional(&applied);
        }
        Err(e) => return Err(io_err("read", &backup, &e)),
    };

    let conf = &paths.resolv_conf;
    if fs::symlink_metadata(conf).is_ok_and(|m| m.file_type().is_symlink()) {
        tracing::warn!(
            path = %conf.display(),
            "dns: {} is now a symlink; keeping it untouched instead of restoring backup",
            conf.display()
        );
        remove_optional(&applied)?;
        return remove_optional(&backup);
    }

    let restore = match fs::read(conf) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => true,
        Err(e) => return Err(io_err("read", conf, &e)),
        Ok(current) => match fs::read(&applied) {
            // Absent `applied` (pre-T48 backup or crash before writing applied) falls back to restore.
            Err(e) if e.kind() == io::ErrorKind::NotFound => true,
            Err(e) => return Err(io_err("read", &applied, &e)),
            Ok(expected) if current == expected => true,
            Ok(_) => {
                let current_text = String::from_utf8_lossy(&current);
                if current_text.contains(&marker_prefix(iface)) {
                    tracing::warn!(
                        path = %conf.display(),
                        "dns: external edits to {} were overwritten when restoring original DNS",
                        conf.display()
                    );
                    true
                } else {
                    tracing::warn!(
                        path = %conf.display(),
                        "dns: {} was replaced by another program while the Tunnel was up; keeping its contents",
                        conf.display()
                    );
                    false
                }
            }
        },
    };

    if restore {
        write_in_place(conf, &original).map_err(|e| io_err("restore", conf, &e))?;
    }
    remove_optional(&applied)?;
    remove_optional(&backup)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn full_is_default_route_for_every_domain() {
        let a = link_args(&DnsConfig {
            iface: "tk0".into(),
            servers: vec![ip("10.0.0.53"), ip("fd00::53")],
            scope: DnsScope::Primary,
        });
        assert_eq!(
            a.servers,
            vec![
                (libc::AF_INET, vec![10, 0, 0, 53]),
                (
                    libc::AF_INET6,
                    vec![0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x53]
                ),
            ]
        );
        assert_eq!(a.domains, vec![(".".to_owned(), true)]);
        assert!(a.default_route);
    }

    #[test]
    fn split_is_routing_only_never_default() {
        let a = link_args(&DnsConfig {
            iface: "tk0".into(),
            servers: vec![ip("10.0.0.53")],
            scope: DnsScope::Match {
                domains: vec!["corp.example".into(), "lab.example.".into()],
            },
        });
        assert_eq!(
            a.domains,
            vec![
                ("corp.example".to_owned(), true),
                ("lab.example".to_owned(), true)
            ]
        );
        assert!(!a.default_route);
    }

    /// The real system bus answers (no privilege needed): resolved is seen
    /// exactly when systemd says it runs, so it is never silently skipped.
    #[tokio::test]
    async fn system_bus_sees_resolved() {
        let Some(bus) = system_bus().await.expect("bus present but failing") else {
            return;
        };
        let active = std::process::Command::new("systemctl")
            .args(["is-active", "systemd-resolved"])
            .output()
            .map(|o| String::from_utf8_lossy(&o.stdout).trim() == "active")
            .unwrap_or(false);
        assert_eq!(has_owner(&bus, RESOLVED).await.unwrap(), active);
        assert!(
            !has_owner(&bus, "org.example.TunnelkeeperNoSuchName")
                .await
                .unwrap()
        );
    }

    #[test]
    fn resolv_conf_owners() {
        assert!(owner(true, "", false).is_some());
        assert!(
            owner(
                false,
                "# Generated by NetworkManager\nnameserver 1.1.1.1\n",
                false
            )
            .is_some()
        );
        assert!(owner(false, "nameserver 1.1.1.1\n", true).is_some());
        assert_eq!(owner(false, "nameserver 1.1.1.1\n", false), None);
    }

    #[test]
    fn render_keeps_options_only() {
        let r = render(
            "search home\nnameserver 192.168.1.1\noptions edns0 trust-ad\n",
            "tk0",
            &[ip("10.0.0.53")],
        );
        assert!(r.contains("nameserver 10.0.0.53\n"));
        assert!(r.contains("options edns0 trust-ad\n"));
        assert!(!r.contains("192.168.1.1"));
        assert!(!r.contains("search home"));
    }

    fn scratch(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("tk-dns-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn resolvconf_skips_systemds_resolvectl_link() {
        let dir = scratch("shim");
        let resolvectl = dir.join("resolvectl");
        fs::write(&resolvectl, "").unwrap();
        let shim = dir.join("shim-resolvconf");
        std::os::unix::fs::symlink(&resolvectl, &shim).unwrap();
        let real = dir.join("resolvconf");
        fs::write(&real, "").unwrap();
        let missing = dir.join("missing");

        assert_eq!(first_resolvconf(&[&missing, &shim]), None);
        assert_eq!(first_resolvconf(&[&shim, &real]), Some(real.clone()));
        // openresolv / Debian resolvconf behind a usrmerge link still count.
        let link = dir.join("sbin-resolvconf");
        std::os::unix::fs::symlink(&real, &link).unwrap();
        assert_eq!(first_resolvconf(&[&link]), Some(link.clone()));
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn file_backend_backs_up_and_restores() {
        let dir = scratch("file");
        let paths = Paths {
            resolv_conf: dir.join("resolv.conf"),
            state_dir: dir.join("state"),
        };
        fs::create_dir_all(&paths.state_dir).unwrap();
        let original = "nameserver 192.168.1.1\noptions edns0\n";
        fs::write(&paths.resolv_conf, original).unwrap();

        file_set(&paths, "tk0", &[ip("10.0.0.53")], false).unwrap();
        let ours = fs::read_to_string(&paths.resolv_conf).unwrap();
        assert!(ours.contains("nameserver 10.0.0.53") && !ours.contains("192.168.1.1"));
        // Replace: the backup stays the first original.
        file_set(&paths, "tk0", &[ip("10.0.0.54")], false).unwrap();
        assert_eq!(fs::read_to_string(paths.backup("tk0")).unwrap(), original);

        file_clear(&paths, "tk0").unwrap();
        assert_eq!(fs::read_to_string(&paths.resolv_conf).unwrap(), original);
        assert!(!paths.backup("tk0").exists());
        assert!(!paths.applied("tk0").exists());
        file_clear(&paths, "tk0").unwrap();
        assert_eq!(fs::read_to_string(&paths.resolv_conf).unwrap(), original);
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn file_backend_refuses_managed_resolv_conf() {
        let dir = scratch("managed");
        let paths = Paths {
            resolv_conf: dir.join("resolv.conf"),
            state_dir: dir.clone(),
        };
        fs::write(dir.join("stub"), "nameserver 127.0.0.53\n").unwrap();
        std::os::unix::fs::symlink(dir.join("stub"), &paths.resolv_conf).unwrap();
        assert!(matches!(
            file_set(&paths, "tk0", &[ip("10.0.0.53")], false),
            Err(PlatformError::Os(_))
        ));
        assert_eq!(
            fs::read_to_string(dir.join("stub")).unwrap(),
            "nameserver 127.0.0.53\n"
        );
        assert!(!paths.backup("tk0").exists());
        fs::remove_dir_all(&dir).unwrap();
    }

    /// Written by another process: a fork in a parallel test would inherit our
    /// write fd, and exec refuses a file open for writing (ETXTBSY).
    fn write_script(path: &Path, body: &str) {
        let mut install = Command::new("install")
            .args(["-m", "755", "/dev/stdin"])
            .arg(path)
            .stdin(Stdio::piped())
            .spawn()
            .unwrap();
        let mut stdin = install.stdin.take().unwrap();
        stdin.write_all(body.as_bytes()).unwrap();
        drop(stdin);
        assert!(install.wait().unwrap().success());
    }

    #[test]
    fn openresolv_uses_exclusive_flag_and_cleans_up_signature_mismatch() {
        let dir = scratch("openresolv");
        let paths = Paths {
            resolv_conf: dir.join("resolv.conf"),
            state_dir: dir.join("state"),
        };
        fs::create_dir_all(&paths.state_dir).unwrap();
        let rc = dir.join("resolvconf");
        let calls = dir.join("calls.log");
        let key = dir.join("key");
        let excl = dir.join("excl");
        let fail_sig = dir.join("fail_sig");
        let stdin_file = dir.join("stdin.txt");
        write_script(
            &rc,
            &format!(
                r#"#!/bin/sh
set -eu
if [ "${{1:-}}" = "--version" ]; then
  echo "openresolv 3.17.4"
  exit 0
fi
printf '%s\n' "$*" >> "{calls}"
if [ "${{1:-}}" = "-x" ] && [ "${{2:-}}" = "-a" ]; then
  if [ -f "{fail_sig}" ]; then
    : > "{key}"
    : > "{excl}"
    echo "resolvconf: signature mismatch: /etc/resolv.conf" >&2
    echo "resolvconf: run 'resolvconf -u' to update" >&2
    exit 1
  fi
  cat > "{stdin_file}"
  : > "{key}"
  : > "{excl}"
  exit 0
fi
if [ "${{1:-}}" = "-d" ]; then
  rm -f "{key}" "{excl}"
  exit 0
fi
exit 2
"#,
                calls = calls.display(),
                fail_sig = fail_sig.display(),
                key = key.display(),
                excl = excl.display(),
                stdin_file = stdin_file.display(),
            ),
        );

        resolvconf_set(&rc, &paths, "tk0", &[ip("10.0.0.53")]).unwrap();
        assert!(paths.marker("tk0").exists());
        assert_eq!(
            fs::read_to_string(&stdin_file).unwrap(),
            "nameserver 10.0.0.53\n"
        );
        assert!(
            fs::read_to_string(&calls)
                .unwrap()
                .contains("-x -a tunnelkeeper-tk0")
        );
        resolvconf_clear_with(Some(&rc), &paths, "tk0").unwrap();
        assert!(!paths.marker("tk0").exists());
        assert!(!key.exists() && !excl.exists());

        fs::write(&calls, "").unwrap();
        fs::write(&fail_sig, "").unwrap();
        let err = resolvconf_set(&rc, &paths, "tk0", &[ip("10.0.0.53")]).unwrap_err();
        let msg = err.to_string();
        assert!(msg.contains("signature mismatch"), "unexpected err: {msg}");
        assert!(
            msg.contains("# Generated by resolvconf"),
            "missing signature hint: {msg}"
        );
        assert!(msg.contains("resolvconf -u"), "missing -u hint: {msg}");
        assert!(!paths.marker("tk0").exists());
        assert!(!key.exists() && !excl.exists());
        let logged = fs::read_to_string(&calls).unwrap();
        assert!(logged.contains("-x -a tunnelkeeper-tk0"));
        assert!(logged.contains("-d tunnelkeeper-tk0"));
        fs::remove_dir_all(&dir).unwrap();
    }

    /// Input larger than the pipe holds, so the write always meets the exit.
    #[test]
    fn resolvconf_early_exit_keeps_its_reason() {
        let dir = scratch("resolvconf-early-exit");
        let rc = dir.join("resolvconf");
        write_script(&rc, "#!/bin/sh\necho 'no such interface' >&2\nexit 1\n");
        let err = run_resolvconf(&rc, &["-a", "tk0"], &"#".repeat(1 << 20)).unwrap_err();
        let msg = err.to_string();
        assert!(msg.contains("no such interface"), "unexpected err: {msg}");
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn debian_resolvconf_does_not_pass_exclusive_flag() {
        let dir = scratch("deb-resolvconf");
        let paths = Paths {
            resolv_conf: dir.join("resolv.conf"),
            state_dir: dir.join("state"),
        };
        fs::create_dir_all(&paths.state_dir).unwrap();
        let rc = dir.join("resolvconf");
        let calls = dir.join("calls.log");
        write_script(
            &rc,
            &format!(
                r#"#!/bin/sh
set -eu
if [ "${{1:-}}" = "--version" ]; then
  echo "Debian resolvconf 1.94"
  exit 0
fi
for a in "$@"; do
  if [ "$a" = "-x" ]; then
    echo "resolvconf: invalid option -- 'x'" >&2
    exit 99
  fi
done
printf '%s\n' "$*" >> "{calls}"
cat >/dev/null
exit 0
"#,
                calls = calls.display(),
            ),
        );

        resolvconf_set(&rc, &paths, "tk0", &[ip("10.0.0.53")]).unwrap();
        let logged = fs::read_to_string(&calls).unwrap();
        assert_eq!(logged.trim(), "-a tunnelkeeper-tk0");
        assert!(paths.marker("tk0").exists());
        resolvconf_clear_with(Some(&rc), &paths, "tk0").unwrap();
        assert!(!paths.marker("tk0").exists());
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn file_clear_restores_after_rename_and_reports_edit() {
        let dir = scratch("rename-edit");
        let paths = Paths {
            resolv_conf: dir.join("resolv.conf"),
            state_dir: dir.join("state"),
        };
        fs::create_dir_all(&paths.state_dir).unwrap();
        let original = "nameserver 192.168.1.1\noptions edns0\n";
        fs::write(&paths.resolv_conf, original).unwrap();

        file_set(&paths, "tk0", &[ip("10.0.0.53")], false).unwrap();
        let mut edited = fs::read_to_string(&paths.resolv_conf).unwrap();
        edited.push_str("# external edit via rename\n");
        let tmp = dir.join("resolv.conf.sed");
        fs::write(&tmp, edited).unwrap();
        fs::rename(&tmp, &paths.resolv_conf).unwrap();

        file_clear(&paths, "tk0").unwrap();
        assert_eq!(fs::read_to_string(&paths.resolv_conf).unwrap(), original);
        assert!(!paths.backup("tk0").exists());
        assert!(!paths.applied("tk0").exists());
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn file_clear_keeps_foreign_replacement_and_symlink() {
        let dir = scratch("foreign");
        let paths = Paths {
            resolv_conf: dir.join("resolv.conf"),
            state_dir: dir.join("state"),
        };
        fs::create_dir_all(&paths.state_dir).unwrap();
        let original = "nameserver 192.168.1.1\n";
        fs::write(&paths.resolv_conf, original).unwrap();

        file_set(&paths, "tk0", &[ip("10.0.0.53")], false).unwrap();
        let tmp = dir.join("foreign.tmp");
        let foreign = "nameserver 8.8.8.8\n";
        fs::write(&tmp, foreign).unwrap();
        fs::rename(&tmp, &paths.resolv_conf).unwrap();

        file_clear(&paths, "tk0").unwrap();
        assert_eq!(fs::read_to_string(&paths.resolv_conf).unwrap(), foreign);
        assert!(!paths.backup("tk0").exists());
        assert!(!paths.applied("tk0").exists());

        // Symlink replacement: keep symlink and target untouched, clean up state.
        fs::write(&paths.resolv_conf, original).unwrap();
        file_set(&paths, "tk0", &[ip("10.0.0.53")], false).unwrap();
        let target = dir.join("stub.resolv.conf");
        fs::write(&target, "nameserver 1.1.1.1\n").unwrap();
        fs::remove_file(&paths.resolv_conf).unwrap();
        std::os::unix::fs::symlink(&target, &paths.resolv_conf).unwrap();

        file_clear(&paths, "tk0").unwrap();
        assert!(
            fs::symlink_metadata(&paths.resolv_conf)
                .unwrap()
                .file_type()
                .is_symlink()
        );
        assert_eq!(fs::read_to_string(&target).unwrap(), "nameserver 1.1.1.1\n");
        assert!(!paths.backup("tk0").exists());
        assert!(!paths.applied("tk0").exists());
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn file_set_checks_owner_on_reconnect_if_marker_missing() {
        let dir = scratch("reconnect-owner");
        let paths = Paths {
            resolv_conf: dir.join("resolv.conf"),
            state_dir: dir.join("state"),
        };
        fs::create_dir_all(&paths.state_dir).unwrap();
        let original = "nameserver 192.168.1.1\n";
        fs::write(&paths.resolv_conf, original).unwrap();

        file_set(&paths, "tk0", &[ip("10.0.0.53")], false).unwrap();
        // NM replaced resolv.conf while reconnecting (no marker).
        let nm_conf = "# Generated by NetworkManager\nnameserver 1.1.1.1\n";
        fs::write(&paths.resolv_conf, nm_conf).unwrap();
        assert!(matches!(
            file_set(&paths, "tk0", &[ip("10.0.0.54")], false),
            Err(PlatformError::Os(_))
        ));
        assert_eq!(fs::read_to_string(&paths.resolv_conf).unwrap(), nm_conf);

        // Plain file without marker while NM is running on the bus.
        fs::write(&paths.resolv_conf, "nameserver 1.1.1.1\n").unwrap();
        assert!(matches!(
            file_set(&paths, "tk0", &[ip("10.0.0.54")], true),
            Err(PlatformError::Os(_))
        ));

        // Replaced by symlink while backup already exists.
        let target = dir.join("stub");
        fs::write(&target, "nameserver 127.0.0.53\n").unwrap();
        fs::remove_file(&paths.resolv_conf).unwrap();
        std::os::unix::fs::symlink(&target, &paths.resolv_conf).unwrap();
        assert!(matches!(
            file_set(&paths, "tk0", &[ip("10.0.0.54")], false),
            Err(PlatformError::Os(_))
        ));
        assert_eq!(
            fs::read_to_string(&target).unwrap(),
            "nameserver 127.0.0.53\n"
        );
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn file_clear_restores_when_applied_absent() {
        let dir = scratch("no-applied");
        let paths = Paths {
            resolv_conf: dir.join("resolv.conf"),
            state_dir: dir.join("state"),
        };
        fs::create_dir_all(&paths.state_dir).unwrap();
        let original = "nameserver 192.168.1.1\n";
        fs::write(&paths.resolv_conf, original).unwrap();

        file_set(&paths, "tk0", &[ip("10.0.0.53")], false).unwrap();
        fs::remove_file(paths.applied("tk0")).unwrap();
        fs::write(&paths.resolv_conf, "nameserver 10.0.0.53\n# edited\n").unwrap();

        file_clear(&paths, "tk0").unwrap();
        assert_eq!(fs::read_to_string(&paths.resolv_conf).unwrap(), original);
        assert!(!paths.backup("tk0").exists());
        assert!(!paths.applied("tk0").exists());
        fs::remove_dir_all(&dir).unwrap();
    }
}
