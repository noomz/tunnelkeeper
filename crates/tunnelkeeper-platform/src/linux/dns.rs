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
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()?;
    child
        .stdin
        .take()
        .expect("piped stdin")
        .write_all(stdin.as_bytes())?;
    let out = child.wait_with_output()?;
    if out.status.success() {
        Ok(())
    } else {
        Err(io::Error::other(format!(
            "{} {}",
            out.status,
            String::from_utf8_lossy(&out.stderr).trim()
        )))
    }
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
    run_resolvconf(rc, &["-a", &record(iface)], &nameservers(servers)).map_err(|e| {
        let _ = fs::remove_file(&marker);
        io_err("resolvconf -a", rc, &e)
    })
}

fn resolvconf_clear(paths: &Paths, iface: &str) -> Result<()> {
    let marker = paths.marker(iface);
    if !marker.exists() {
        return Ok(());
    }
    if let Some(rc) = resolvconf() {
        run_resolvconf(&rc, &["-d", &record(iface)], "")
            .map_err(|e| io_err("resolvconf -d", &rc, &e))?;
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

/// Our servers first-and-only; the original's `options` lines kept.
pub(crate) fn render(original: &str, iface: &str, servers: &[IpAddr]) -> String {
    let mut out =
        format!("# tunnelkeeper: DNS of {iface}; the original comes back when it disconnects.\n");
    out.push_str(&nameservers(servers));
    for line in original.lines() {
        if line.trim_start().starts_with("options") {
            out.push_str(line);
            out.push('\n');
        }
    }
    out
}

/// The unit may write only the file itself (`ProtectSystem=strict`), so
/// no temp file + rename in `/etc`.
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
    // A replace keeps the first original, not our own earlier write.
    let original = match fs::read_to_string(&backup) {
        Ok(saved) => saved,
        Err(_) => {
            if let Some(who) = owner(symlink, &current, nm_running) {
                return Err(PlatformError::Os(format!(
                    "dns: {} is managed by {who}; install systemd-resolved",
                    conf.display()
                )));
            }
            write_atomic(&backup, current.as_bytes()).map_err(|e| io_err("write", &backup, &e))?;
            current
        }
    };
    write_in_place(conf, render(&original, iface, servers).as_bytes())
        .map_err(|e| io_err("write", conf, &e))
}

pub(crate) fn file_clear(paths: &Paths, iface: &str) -> Result<()> {
    let backup = paths.backup(iface);
    let Ok(original) = fs::read(&backup) else {
        return Ok(());
    };
    write_in_place(&paths.resolv_conf, &original)
        .map_err(|e| io_err("restore", &paths.resolv_conf, &e))?;
    fs::remove_file(&backup).map_err(|e| io_err("remove", &backup, &e))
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
}
