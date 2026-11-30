//! In-memory [`Platform`] (V11). Clones share one state, so a clone can stand
//! for the Daemon after a restart reverting what the earlier run applied.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex, MutexGuard};

use tokio::sync::watch;

use crate::{Address, DnsConfig, InterfaceInfo, Platform, PlatformError, Route, Uplink};

type Result<T> = std::result::Result<T, PlatformError>;

/// Operations whose next call [`FakePlatform::fail_next`] can make fail.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Op {
    CreateTun,
    HoldTun,
    DestroyTun,
    AddAddress,
    RemoveAddress,
    AddRoute,
    RemoveRoute,
    SetDns,
    ClearDns,
    Interfaces,
    Uplink,
}

/// Everything the fake OS holds.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FakeState {
    /// Interfaces that exist without the Daemon (en0 and the like).
    pub physical: BTreeSet<String>,
    pub tuns: BTreeSet<String>,
    /// Tuns the Daemon holds itself (`hold_tun`); a subset of `tuns`.
    pub held: BTreeSet<String>,
    pub addresses: BTreeSet<Address>,
    pub routes: BTreeSet<Route>,
    pub dns: BTreeMap<String, DnsConfig>,
    pub uplink: Option<Uplink>,
}

impl FakeState {
    /// Nothing the Daemon applies is present.
    pub fn is_clean(&self) -> bool {
        self.tuns.is_empty()
            && self.addresses.is_empty()
            && self.routes.is_empty()
            && self.dns.is_empty()
    }

    fn has_iface(&self, name: &str) -> bool {
        self.physical.contains(name) || self.tuns.contains(name)
    }

    fn require_iface(&self, name: &str) -> Result<()> {
        if self.has_iface(name) {
            Ok(())
        } else {
            Err(PlatformError::NoSuchInterface(name.to_owned()))
        }
    }
}

#[derive(Debug)]
struct Inner {
    state: FakeState,
    next_tun: u32,
    fail: Vec<(Op, PlatformError)>,
}

#[derive(Debug, Clone)]
pub struct FakePlatform {
    inner: Arc<Mutex<Inner>>,
    changes: Arc<watch::Sender<u64>>,
}

/// Uplink of [`FakePlatform::new`]: `en0` via 192.0.2.1 (TEST-NET-1).
pub fn default_uplink() -> Uplink {
    Uplink {
        iface: "en0".to_owned(),
        gateway: "192.0.2.1".parse().expect("valid address"),
    }
}

impl Default for FakePlatform {
    fn default() -> Self {
        Self::new()
    }
}

impl FakePlatform {
    /// A machine with one physical interface up as the uplink.
    pub fn new() -> Self {
        let uplink = default_uplink();
        let state = FakeState {
            physical: BTreeSet::from([uplink.iface.clone()]),
            uplink: Some(uplink),
            ..FakeState::default()
        };
        Self {
            inner: Arc::new(Mutex::new(Inner {
                state,
                next_tun: 0,
                fail: Vec::new(),
            })),
            changes: Arc::new(watch::channel(0).0),
        }
    }

    pub fn state(&self) -> FakeState {
        self.lock().state.clone()
    }

    pub fn is_clean(&self) -> bool {
        self.lock().state.is_clean()
    }

    /// The next call of `op` fails with [`PlatformError::Os`]; later calls succeed.
    pub fn fail_next(&self, op: Op) {
        self.fail_next_with(op, PlatformError::Os(format!("injected failure: {op:?}")));
    }

    /// The next call of `op` fails with `err`; later calls succeed.
    pub fn fail_next_with(&self, op: Op, err: PlatformError) {
        self.lock().fail.push((op, err));
    }

    /// Simulate a network change: new uplink (or none) and a bump on
    /// [`Platform::network_changes`].
    pub fn set_uplink(&self, uplink: Option<Uplink>) {
        {
            let mut inner = self.lock();
            if let Some(up) = &uplink {
                inner.state.physical.insert(up.iface.clone());
            }
            inner.state.uplink = uplink;
        }
        self.changes.send_modify(|generation| *generation += 1);
    }

    fn lock(&self) -> MutexGuard<'_, Inner> {
        self.inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    fn run<T>(&self, op: Op, f: impl FnOnce(&mut Inner) -> Result<T>) -> Result<T> {
        let mut inner = self.lock();
        if let Some(i) = inner.fail.iter().position(|(o, _)| *o == op) {
            return Err(inner.fail.remove(i).1);
        }
        f(&mut inner)
    }
}

impl Platform for FakePlatform {
    async fn create_tun(&self) -> Result<String> {
        self.run(Op::CreateTun, |inner| {
            let name = loop {
                let candidate = format!("tun{}", inner.next_tun);
                inner.next_tun += 1;
                if !inner.state.has_iface(&candidate) {
                    break candidate;
                }
            };
            inner.state.tuns.insert(name.clone());
            Ok(name)
        })
    }

    async fn hold_tun(&self, name: &str) -> Result<()> {
        self.run(Op::HoldTun, |inner| {
            let s = &mut inner.state;
            if !s.tuns.contains(name) {
                return Err(PlatformError::NoSuchInterface(name.to_owned()));
            }
            s.held.insert(name.to_owned());
            Ok(())
        })
    }

    async fn destroy_tun(&self, name: &str) -> Result<()> {
        self.run(Op::DestroyTun, |inner| {
            let s = &mut inner.state;
            if s.tuns.remove(name) {
                s.held.remove(name);
                s.addresses.retain(|a| a.iface != name);
                s.routes.retain(|r| r.iface() != name);
                s.dns.remove(name);
            }
            Ok(())
        })
    }

    async fn add_address(&self, address: &Address) -> Result<()> {
        self.run(Op::AddAddress, |inner| {
            let s = &mut inner.state;
            s.require_iface(&address.iface)?;
            if !s.addresses.insert(address.clone()) {
                return Err(PlatformError::AlreadyExists(format!("address {address:?}")));
            }
            Ok(())
        })
    }

    async fn remove_address(&self, address: &Address) -> Result<()> {
        self.run(Op::RemoveAddress, |inner| {
            inner.state.addresses.remove(address);
            Ok(())
        })
    }

    async fn add_route(&self, route: &Route) -> Result<()> {
        self.run(Op::AddRoute, |inner| {
            let s = &mut inner.state;
            s.require_iface(route.iface())?;
            // Like the kernel: one route per destination, whatever its next hop.
            if s.routes.iter().any(|r| r.dest == route.dest) || !s.routes.insert(route.clone()) {
                return Err(PlatformError::AlreadyExists(format!("route {route:?}")));
            }
            Ok(())
        })
    }

    async fn remove_route(&self, route: &Route) -> Result<()> {
        self.run(Op::RemoveRoute, |inner| {
            inner.state.routes.remove(route);
            Ok(())
        })
    }

    async fn set_dns(&self, dns: &DnsConfig) -> Result<()> {
        self.run(Op::SetDns, |inner| {
            let s = &mut inner.state;
            s.require_iface(&dns.iface)?;
            s.dns.insert(dns.iface.clone(), dns.clone());
            Ok(())
        })
    }

    async fn clear_dns(&self, iface: &str) -> Result<()> {
        self.run(Op::ClearDns, |inner| {
            inner.state.dns.remove(iface);
            Ok(())
        })
    }

    async fn interfaces(&self) -> Result<Vec<InterfaceInfo>> {
        self.run(Op::Interfaces, |inner| {
            let s = &inner.state;
            let info = |name: &String, tunnel: bool| InterfaceInfo {
                name: name.clone(),
                addrs: s
                    .addresses
                    .iter()
                    .filter(|a| &a.iface == name)
                    .map(|a| a.addr)
                    .collect(),
                tunnel,
            };
            Ok(s.physical
                .iter()
                .map(|n| info(n, false))
                .chain(s.tuns.iter().map(|n| info(n, true)))
                .collect())
        })
    }

    async fn uplink(&self) -> Result<Option<Uplink>> {
        self.run(Op::Uplink, |inner| Ok(inner.state.uplink.clone()))
    }

    fn network_changes(&self) -> watch::Receiver<u64> {
        self.changes.subscribe()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Applied, DnsScope, RouteVia};

    fn into(iface: &str, dest: &str) -> Route {
        Route {
            dest: dest.parse().unwrap(),
            via: RouteVia::Interface {
                iface: iface.to_owned(),
            },
        }
    }

    fn vip(iface: &str) -> Address {
        Address {
            iface: iface.to_owned(),
            addr: "10.8.0.2/24".parse().unwrap(),
            peer: None,
        }
    }

    fn split_dns(iface: &str) -> DnsConfig {
        DnsConfig {
            iface: iface.to_owned(),
            servers: vec!["10.8.0.1".parse().unwrap()],
            scope: DnsScope::Match {
                domains: vec!["corp.example".to_owned()],
            },
        }
    }

    #[tokio::test]
    async fn fake_rejects_unknown_interface() {
        let p = FakePlatform::new();
        assert_eq!(
            p.add_route(&into("tun9", "10.0.0.0/8")).await,
            Err(PlatformError::NoSuchInterface("tun9".to_owned()))
        );
        assert!(matches!(
            p.add_address(&vip("tun9")).await,
            Err(PlatformError::NoSuchInterface(_))
        ));
        assert!(matches!(
            p.set_dns(&split_dns("tun9")).await,
            Err(PlatformError::NoSuchInterface(_))
        ));
        assert!(p.is_clean());
    }

    #[tokio::test]
    async fn fake_duplicate_add_fails() {
        let p = FakePlatform::new();
        let tun = p.create_tun().await.unwrap();
        let r = into(&tun, "10.0.0.0/8");
        p.add_route(&r).await.unwrap();
        assert!(matches!(
            p.add_route(&r).await,
            Err(PlatformError::AlreadyExists(_))
        ));
        p.add_address(&vip(&tun)).await.unwrap();
        assert!(matches!(
            p.add_address(&vip(&tun)).await,
            Err(PlatformError::AlreadyExists(_))
        ));
    }

    #[tokio::test]
    async fn fake_tun_names_unique() {
        let p = FakePlatform::new();
        let a = p.create_tun().await.unwrap();
        let b = p.create_tun().await.unwrap();
        assert_ne!(a, b);
        p.destroy_tun(&a).await.unwrap();
        let c = p.create_tun().await.unwrap();
        assert!(c != a && c != b);
    }

    #[tokio::test]
    async fn fake_removals_idempotent() {
        let p = FakePlatform::new();
        let tun = p.create_tun().await.unwrap();
        let r = into(&tun, "10.0.0.0/8");
        p.add_route(&r).await.unwrap();
        p.remove_route(&r).await.unwrap();
        p.remove_route(&r).await.unwrap();
        p.remove_address(&vip(&tun)).await.unwrap();
        p.clear_dns(&tun).await.unwrap();
        p.destroy_tun(&tun).await.unwrap();
        p.destroy_tun(&tun).await.unwrap();
        assert!(p.is_clean());
    }

    #[tokio::test]
    async fn fake_destroy_tun_cascades() {
        let p = FakePlatform::new();
        let tun = p.create_tun().await.unwrap();
        let up = default_uplink();
        let pin = Route::gateway_pin("203.0.113.10".parse().unwrap(), &up);
        p.add_address(&vip(&tun)).await.unwrap();
        p.add_route(&into(&tun, "10.0.0.0/8")).await.unwrap();
        p.add_route(&pin).await.unwrap();
        p.set_dns(&split_dns(&tun)).await.unwrap();

        p.destroy_tun(&tun).await.unwrap();
        let s = p.state();
        assert!(s.tuns.is_empty() && s.addresses.is_empty() && s.dns.is_empty());
        // The pin rides the uplink, not the Tunnel: it stays until reverted.
        assert_eq!(s.routes, BTreeSet::from([pin]));
    }

    #[tokio::test]
    async fn fake_revert_each_kind() {
        let p = FakePlatform::new();
        let tun = p.create_tun().await.unwrap();
        let addr = vip(&tun);
        let route = into(&tun, "::/0");
        p.add_address(&addr).await.unwrap();
        p.add_route(&route).await.unwrap();
        p.set_dns(&split_dns(&tun)).await.unwrap();

        let records = [
            Applied::Dns { iface: tun.clone() },
            Applied::Route(route),
            Applied::Address(addr),
            Applied::Tun { name: tun.clone() },
        ];
        for (i, rec) in records.iter().enumerate() {
            p.revert(rec).await.unwrap();
            let s = p.state();
            match i {
                0 => assert!(s.dns.is_empty() && !s.routes.is_empty()),
                1 => assert!(s.routes.is_empty() && !s.addresses.is_empty()),
                2 => assert!(s.addresses.is_empty() && !s.tuns.is_empty()),
                _ => assert!(s.is_clean()),
            }
        }
    }

    #[test]
    fn applied_serde_round_trip() {
        let up = default_uplink();
        let records = vec![
            Applied::Tun {
                name: "utun7".to_owned(),
            },
            Applied::Address(vip("utun7")),
            Applied::Route(into("utun7", "::/0")),
            Applied::Route(Route::gateway_pin("203.0.113.10".parse().unwrap(), &up)),
            Applied::Dns {
                iface: "utun7".to_owned(),
            },
        ];
        let json = serde_json::to_string(&records).unwrap();
        let back: Vec<Applied> = serde_json::from_str(&json).unwrap();
        assert_eq!(back, records);
    }

    #[tokio::test]
    async fn fake_hold_tun_needs_tun_and_ends_with_it() {
        let p = FakePlatform::new();
        assert!(matches!(
            p.hold_tun("tun9").await,
            Err(PlatformError::NoSuchInterface(_))
        ));
        let tun = p.create_tun().await.unwrap();
        p.hold_tun(&tun).await.unwrap();
        assert!(p.state().held.contains(&tun));
        p.destroy_tun(&tun).await.unwrap();
        assert!(p.state().held.is_empty() && p.state().is_clean());
    }

    #[tokio::test]
    async fn fake_injected_failure_once() {
        let p = FakePlatform::new();
        p.fail_next(Op::CreateTun);
        assert!(matches!(p.create_tun().await, Err(PlatformError::Os(_))));
        assert!(p.create_tun().await.is_ok());
    }

    #[tokio::test]
    async fn fake_uplink_change_bumps_watch() {
        let p = FakePlatform::new();
        let mut rx = p.network_changes();
        assert!(!rx.has_changed().unwrap());
        let wifi = Uplink {
            iface: "en1".to_owned(),
            gateway: "198.51.100.1".parse().unwrap(),
        };
        p.set_uplink(Some(wifi.clone()));
        assert!(rx.has_changed().unwrap());
        assert_eq!(*rx.borrow_and_update(), 1);
        assert_eq!(p.uplink().await.unwrap(), Some(wifi));
        assert!(
            p.interfaces()
                .await
                .unwrap()
                .iter()
                .any(|i| i.name == "en1" && !i.tunnel)
        );
        p.set_uplink(None);
        assert_eq!(p.uplink().await.unwrap(), None);
    }
}
