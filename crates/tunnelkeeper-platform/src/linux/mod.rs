//! The Linux [`Platform`] (§C.arch T19): persistent `tkN` tun, netlink
//! routes and addresses, systemd-resolved DNS per link (resolvconf /
//! resolv.conf fallback for Full), uplink from the main routing table.

mod dns;
mod ifaces;
mod monitor;
mod net;
mod tun;

use std::collections::BTreeSet;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, MutexGuard};

use ipnet::IpNet;
use tokio::sync::watch;

use crate::{Address, DnsConfig, InterfaceInfo, Platform, PlatformError, Route, Uplink};

type Result<T> = std::result::Result<T, PlatformError>;

/// The real OS. Needs root (`CAP_NET_ADMIN`) for every change; reads work
/// unprivileged. Every call needs a tokio runtime.
pub struct Linux {
    shared: Arc<Shared>,
    dns: dns::Paths,
}

pub(crate) struct Shared {
    /// tun names created and not yet destroyed.
    tuns: Mutex<BTreeSet<String>>,
    /// Last uplink chosen, for the sticky choice.
    uplink: Mutex<Option<Uplink>>,
    changes: watch::Sender<u64>,
}

/// What a network change is: the uplink or a physical interface's addresses.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Fingerprint {
    uplink: Option<Uplink>,
    addrs: Vec<(String, Vec<IpNet>)>,
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|p| p.into_inner())
}

fn os(what: &str, e: &std::io::Error) -> PlatformError {
    PlatformError::Os(format!("{what}: {e}"))
}

impl Shared {
    async fn uplink(&self, ifaces: &[ifaces::Iface]) -> Result<Option<Uplink>> {
        let named: Vec<(String, net::Candidate)> = net::default_candidates()
            .await?
            .into_iter()
            .filter_map(|c| {
                let iface = ifaces
                    .iter()
                    .find(|i| ifaces::index(&i.name) == Some(c.index))?;
                iface.physical().then(|| (iface.name.clone(), c))
            })
            .collect();
        let mut prev = lock(&self.uplink);
        let chosen = net::choose(&named, prev.as_ref());
        prev.clone_from(&chosen);
        Ok(chosen)
    }

    pub(crate) async fn fingerprint(&self) -> Fingerprint {
        let ifaces = ifaces::list().unwrap_or_default();
        let mut addrs: Vec<(String, Vec<IpNet>)> = ifaces
            .iter()
            .filter(|i| i.physical())
            .map(|i| {
                let mut a = i.addrs.clone();
                a.sort();
                (i.name.clone(), a)
            })
            .collect();
        addrs.sort();
        Fingerprint {
            uplink: self.uplink(&ifaces).await.ok().flatten(),
            addrs,
        }
    }
}

impl Linux {
    /// `state_dir` keeps what the DNS fallbacks need to revert after a
    /// crash. Starts the network watch thread; it ends after the Platform drops.
    pub fn new(state_dir: impl Into<PathBuf>) -> Self {
        let shared = Arc::new(Shared {
            tuns: Mutex::new(BTreeSet::new()),
            uplink: Mutex::new(None),
            changes: watch::channel(0).0,
        });
        monitor::spawn(Arc::downgrade(&shared));
        Self {
            shared,
            dns: dns::Paths {
                resolv_conf: PathBuf::from("/etc/resolv.conf"),
                state_dir: state_dir.into(),
            },
        }
    }
}

impl Platform for Linux {
    async fn create_tun(&self) -> Result<String> {
        let name = tun::create().map_err(|e| os("tun", &e))?;
        lock(&self.shared.tuns).insert(name.clone());
        Ok(name)
    }

    /// Persistent tun: exists without a holder (no reader → carrier down,
    /// routes still used).
    async fn hold_tun(&self, name: &str) -> Result<()> {
        if lock(&self.shared.tuns).contains(name) {
            Ok(())
        } else {
            Err(PlatformError::NoSuchInterface(name.to_owned()))
        }
    }

    async fn destroy_tun(&self, name: &str) -> Result<()> {
        net::delete_link(name).await?;
        lock(&self.shared.tuns).remove(name);
        Ok(())
    }

    async fn add_address(&self, address: &Address) -> Result<()> {
        net::add_address(address).await
    }

    async fn remove_address(&self, address: &Address) -> Result<()> {
        net::remove_address(address).await
    }

    async fn add_route(&self, route: &Route) -> Result<()> {
        net::add_route(route).await
    }

    async fn remove_route(&self, route: &Route) -> Result<()> {
        net::remove_route(route).await
    }

    async fn set_dns(&self, dns: &DnsConfig) -> Result<()> {
        let i = ifaces::index(&dns.iface)
            .ok_or_else(|| PlatformError::NoSuchInterface(dns.iface.clone()))?;
        dns::set(&self.dns, dns, i).await
    }

    async fn clear_dns(&self, iface: &str) -> Result<()> {
        dns::clear(&self.dns, iface, ifaces::index(iface)).await
    }

    async fn interfaces(&self) -> Result<Vec<InterfaceInfo>> {
        let tuns = lock(&self.shared.tuns).clone();
        Ok(ifaces::list()
            .map_err(|e| os("interfaces", &e))?
            .into_iter()
            .map(|i| InterfaceInfo {
                tunnel: tuns.contains(&i.name),
                name: i.name,
                addrs: i.addrs,
            })
            .collect())
    }

    async fn uplink(&self) -> Result<Option<Uplink>> {
        let ifaces = ifaces::list().map_err(|e| os("interfaces", &e))?;
        self.shared.uplink(&ifaces).await
    }

    fn network_changes(&self) -> watch::Receiver<u64> {
        self.shared.changes.subscribe()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Reads work without root: interfaces, uplink, routing table.
    #[tokio::test]
    async fn unprivileged_reads() {
        let os = Linux::new(std::env::temp_dir());
        let ifaces = os.interfaces().await.expect("interfaces");
        assert!(ifaces.iter().any(|i| i.name == "lo" && !i.tunnel));
        if let Some(up) = os.uplink().await.expect("uplink") {
            let all = ifaces::list().unwrap();
            let i = all
                .iter()
                .find(|i| i.name == up.iface)
                .expect("uplink listed");
            assert!(i.physical(), "{up:?}");
        }
    }
}
