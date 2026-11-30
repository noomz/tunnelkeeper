use std::future::Future;

use tokio::sync::watch;

use crate::{Address, Applied, DnsConfig, InterfaceInfo, PlatformError, Route, Uplink};

type Result<T> = std::result::Result<T, PlatformError>;

/// Every OS side effect the Daemon makes goes through this trait (V2, V11).
///
/// Adds fail with [`PlatformError::AlreadyExists`] on a duplicate. Removals
/// succeed when the target is already gone, so reverting is idempotent (V1).
pub trait Platform: Send + Sync + 'static {
    /// Reserve a new tun/utun interface and return its name. The Engine
    /// attaches to it (openvpn2 `--dev-node`).
    fn create_tun(&self) -> impl Future<Output = Result<String>> + Send;

    /// The Daemon itself holds tun `name` from [`Platform::create_tun`]: no
    /// Engine opens it (kernel IPsec, §C.arch T23). macOS opens the utun and
    /// keeps the fd until [`Platform::destroy_tun`]; Linux's persistent tun
    /// needs no holder.
    fn hold_tun(&self, name: &str) -> impl Future<Output = Result<()>> + Send;

    /// Destroy a tun/utun. Its addresses, routes and DNS go with it.
    fn destroy_tun(&self, name: &str) -> impl Future<Output = Result<()>> + Send;

    fn add_address(&self, address: &Address) -> impl Future<Output = Result<()>> + Send;

    fn remove_address(&self, address: &Address) -> impl Future<Output = Result<()>> + Send;

    fn add_route(&self, route: &Route) -> impl Future<Output = Result<()>> + Send;

    fn remove_route(&self, route: &Route) -> impl Future<Output = Result<()>> + Send;

    /// Install or replace DNS for `dns.iface`.
    fn set_dns(&self, dns: &DnsConfig) -> impl Future<Output = Result<()>> + Send;

    fn clear_dns(&self, iface: &str) -> impl Future<Output = Result<()>> + Send;

    fn interfaces(&self) -> impl Future<Output = Result<Vec<InterfaceInfo>>> + Send;

    /// The primary physical interface and its router, if any network is up.
    fn uplink(&self) -> impl Future<Output = Result<Option<Uplink>>> + Send;

    /// Bumps on every network change (uplink, addresses); moves Gateway pins
    /// and resets reconnect backoff.
    fn network_changes(&self) -> watch::Receiver<u64>;

    /// Undo one [`Applied`] record.
    fn revert(&self, applied: &Applied) -> impl Future<Output = Result<()>> + Send {
        async move {
            match applied {
                Applied::Tun { name } => self.destroy_tun(name).await,
                Applied::Address(address) => self.remove_address(address).await,
                Applied::Route(route) => self.remove_route(route).await,
                Applied::Dns { iface } => self.clear_dns(iface).await,
            }
        }
    }
}
