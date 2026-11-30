//! The macOS [`Platform`] (§C.arch T18): utun names, PF_ROUTE routes, ioctl
//! addresses, SCDynamicStore DNS, uplink from the routing table.

mod addr;
mod dns;
mod monitor;
mod route;
mod sockaddr;
mod utun;

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::CString;
use std::os::fd::OwnedFd;
use std::sync::{Arc, Mutex, MutexGuard};

use ipnet::IpNet;
use tokio::sync::watch;

pub use utun::open_utun;

use crate::{Address, DnsConfig, InterfaceInfo, Platform, PlatformError, Route, Uplink};

type Result<T> = std::result::Result<T, PlatformError>;

/// The real OS. Needs root for every change; reads work unprivileged.
pub struct MacOs {
    shared: Arc<Shared>,
}

pub(crate) struct Shared {
    /// utun names handed out and not yet destroyed.
    reserved: Mutex<BTreeSet<String>>,
    /// utuns the Daemon holds open itself (`hold_tun`): each lives while its fd does.
    held: Mutex<BTreeMap<String, OwnedFd>>,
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

/// Interface index, None when it does not exist.
pub(crate) fn index(iface: &str) -> Option<u16> {
    let name = CString::new(iface).ok()?;
    // SAFETY: `name` is NUL-terminated and outlives the call.
    let i = unsafe { libc::if_nametoindex(name.as_ptr()) };
    u16::try_from(i).ok().filter(|i| *i != 0)
}

impl Shared {
    fn uplink(&self, ifaces: &[addr::Iface]) -> Result<Option<Uplink>> {
        let cands = route::default_candidates().map_err(|e| os("routing table", &e))?;
        let named: Vec<(String, route::Candidate)> = cands
            .into_iter()
            .filter_map(|c| {
                let iface = ifaces.iter().find(|i| index(&i.name) == Some(c.index))?;
                iface.physical().then(|| (iface.name.clone(), c))
            })
            .collect();
        let mut prev = lock(&self.uplink);
        let chosen = route::choose(&named, prev.as_ref());
        prev.clone_from(&chosen);
        Ok(chosen)
    }

    pub(crate) fn fingerprint(&self) -> Fingerprint {
        let ifaces = addr::list().unwrap_or_default();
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
            uplink: self.uplink(&ifaces).ok().flatten(),
            addrs,
        }
    }
}

impl MacOs {
    /// Starts the network watch thread; it ends after the Platform drops.
    pub fn new() -> Self {
        let shared = Arc::new(Shared {
            reserved: Mutex::new(BTreeSet::new()),
            held: Mutex::new(BTreeMap::new()),
            uplink: Mutex::new(None),
            changes: watch::channel(0).0,
        });
        monitor::spawn(Arc::downgrade(&shared));
        Self { shared }
    }
}

impl Default for MacOs {
    fn default() -> Self {
        Self::new()
    }
}

impl Platform for MacOs {
    async fn create_tun(&self) -> Result<String> {
        let present: BTreeSet<String> = addr::list()
            .map_err(|e| os("interfaces", &e))?
            .into_iter()
            .map(|i| i.name)
            .collect();
        let mut reserved = lock(&self.shared.reserved);
        let name = utun::pick(|n| reserved.contains(n) || present.contains(n))
            .map_err(|e| os("utun", &e))?;
        reserved.insert(name.clone());
        Ok(name)
    }

    async fn hold_tun(&self, name: &str) -> Result<()> {
        if !lock(&self.shared.reserved).contains(name) {
            return Err(PlatformError::NoSuchInterface(name.to_owned()));
        }
        let fd = utun::open_utun(name).map_err(|e| os("utun", &e))?;
        lock(&self.shared.held).insert(name.to_owned(), fd);
        Ok(())
    }

    /// Releases the name. The utun itself dies with the fd holding it: the
    /// Engine's, or ours after `hold_tun`.
    async fn destroy_tun(&self, name: &str) -> Result<()> {
        lock(&self.shared.held).remove(name);
        lock(&self.shared.reserved).remove(name);
        Ok(())
    }

    async fn add_address(&self, address: &Address) -> Result<()> {
        addr::add(address)
    }

    async fn remove_address(&self, address: &Address) -> Result<()> {
        addr::remove(address)
    }

    async fn add_route(&self, route: &Route) -> Result<()> {
        route::add(route)
    }

    async fn remove_route(&self, route: &Route) -> Result<()> {
        route::remove(route)
    }

    async fn set_dns(&self, dns: &DnsConfig) -> Result<()> {
        let addrs = addr::addrs_of(&dns.iface).map_err(|e| os("interfaces", &e))?;
        dns::set(dns, &addrs)
    }

    async fn clear_dns(&self, iface: &str) -> Result<()> {
        dns::clear(iface)
    }

    async fn interfaces(&self) -> Result<Vec<InterfaceInfo>> {
        let reserved = lock(&self.shared.reserved).clone();
        Ok(addr::list()
            .map_err(|e| os("interfaces", &e))?
            .into_iter()
            .map(|i| InterfaceInfo {
                tunnel: reserved.contains(&i.name),
                name: i.name,
                addrs: i.addrs,
            })
            .collect())
    }

    async fn uplink(&self) -> Result<Option<Uplink>> {
        let ifaces = addr::list().map_err(|e| os("interfaces", &e))?;
        self.shared.uplink(&ifaces)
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
        let os = MacOs::new();
        let ifaces = os.interfaces().await.expect("interfaces");
        assert!(ifaces.iter().any(|i| i.name == "lo0" && !i.tunnel));
        if let Some(up) = os.uplink().await.expect("uplink") {
            let phys = addr::list().unwrap();
            let i = phys
                .iter()
                .find(|i| i.name == up.iface)
                .expect("uplink iface listed");
            assert!(i.physical(), "{up:?}");
        }
        assert_eq!(index("lo0"), Some(1));
        assert_eq!(index("no-such-if0"), None);
    }
}
