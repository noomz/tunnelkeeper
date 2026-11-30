//! Routes, addresses and links over rtnetlink (§C.arch T19). Default
//! routes stay the system's: a `/0` goes in as two `/1` halves.

use std::net::{IpAddr, Ipv4Addr};

use futures_util::TryStreamExt;
use ipnet::IpNet;
use rtnetlink::packet_route::AddressFamily;
use rtnetlink::packet_route::address::{AddressAttribute, AddressMessage};
use rtnetlink::packet_route::route::{
    RouteAddress, RouteAttribute, RouteHeader, RouteMessage, RouteScope, RouteType,
};
use rtnetlink::{Handle, LinkUnspec, RouteMessageBuilder};

use super::ifaces::index;
use crate::split::halves;
use crate::{Address, PlatformError, Route, RouteVia, Uplink};

type Result<T> = std::result::Result<T, PlatformError>;

/// A netlink connection for one operation; it ends when the handle drops.
pub(crate) fn connect() -> Result<Handle> {
    let (conn, handle, _) =
        rtnetlink::new_connection().map_err(|e| PlatformError::Os(format!("netlink: {e}")))?;
    tokio::spawn(conn);
    Ok(handle)
}

/// Positive errno of a kernel refusal.
pub(crate) fn errno(e: &rtnetlink::Error) -> Option<i32> {
    match e {
        rtnetlink::Error::NetlinkError(m) => m.code.map(|c| -c.get()),
        _ => None,
    }
}

fn os(what: &str, e: &rtnetlink::Error) -> PlatformError {
    match errno(e) {
        Some(n) => PlatformError::Os(format!("{what}: {}", std::io::Error::from_raw_os_error(n))),
        None => PlatformError::Os(format!("{what}: {e}")),
    }
}

/// The kernel refuses routes through a down link; neither Engine raises it.
async fn up(h: &Handle, index: u32, iface: &str) -> Result<()> {
    h.link()
        .set(LinkUnspec::new_with_index(index).up().build())
        .execute()
        .await
        .map_err(|e| os(&format!("link {iface} up"), &e))
}

/// Deletes a link; one already gone is Ok.
pub(crate) async fn delete_link(iface: &str) -> Result<()> {
    let Some(i) = index(iface) else {
        return Ok(());
    };
    match connect()?.link().del(i).execute().await {
        Err(e) if errno(&e) != Some(libc::ENODEV) => Err(os(&format!("delete {iface}"), &e)),
        _ => Ok(()),
    }
}

fn address_message(index: u32, a: &Address) -> AddressMessage {
    let mut m = AddressMessage::default();
    m.header.index = index;
    m.header.prefix_len = a.addr.prefix_len();
    m.header.family = match a.addr {
        IpNet::V4(_) => AddressFamily::Inet,
        IpNet::V6(_) => AddressFamily::Inet6,
    };
    let local = a.addr.addr();
    m.attributes.push(AddressAttribute::Local(local));
    m.attributes
        .push(AddressAttribute::Address(a.peer.unwrap_or(local)));
    m
}

pub(crate) async fn add_address(a: &Address) -> Result<()> {
    let i = index(&a.iface).ok_or_else(|| PlatformError::NoSuchInterface(a.iface.clone()))?;
    let h = connect()?;
    up(&h, i, &a.iface).await?;
    let mut req = h.address().add(i, a.addr.addr(), a.addr.prefix_len());
    *req.message_mut() = address_message(i, a);
    match req.execute().await {
        Ok(()) => Ok(()),
        Err(e) if errno(&e) == Some(libc::EEXIST) => Err(PlatformError::AlreadyExists(format!(
            "address {} on {}",
            a.addr, a.iface
        ))),
        Err(e) => Err(os(&format!("add address {}", a.addr), &e)),
    }
}

pub(crate) async fn remove_address(a: &Address) -> Result<()> {
    let Some(i) = index(&a.iface) else {
        return Ok(());
    };
    match connect()?
        .address()
        .del(address_message(i, a))
        .execute()
        .await
    {
        Err(e) if !matches!(errno(&e), Some(libc::EADDRNOTAVAIL | libc::ENODEV)) => {
            Err(os(&format!("remove address {}", a.addr), &e))
        }
        _ => Ok(()),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Hop {
    Link(u32),
    Router(IpAddr, u32),
}

/// None: the interface is gone (its routes went with it).
fn hop(via: &RouteVia) -> Option<Hop> {
    match via {
        RouteVia::Interface { iface } => index(iface).map(Hop::Link),
        RouteVia::Gateway { addr, iface } => index(iface).map(|i| Hop::Router(*addr, i)),
    }
}

/// Same message for add and delete: protocol static + exact dst, oif and
/// gateway, so a delete never takes a route someone else added.
fn route_message(dest: IpNet, hop: Hop) -> Result<RouteMessage> {
    let bad = |_| PlatformError::Os(format!("route {dest}: bad message"));
    let b = RouteMessageBuilder::<IpAddr>::new()
        .destination_prefix(dest.addr(), dest.prefix_len())
        .map_err(bad)?;
    let b = match hop {
        Hop::Link(i) => b.output_interface(i).scope(RouteScope::Link),
        Hop::Router(gw, i) => b.gateway(gw).map_err(bad)?.output_interface(i),
    };
    Ok(b.build())
}

pub(crate) async fn add_route(route: &Route) -> Result<()> {
    let hop =
        hop(&route.via).ok_or_else(|| PlatformError::NoSuchInterface(route.iface().into()))?;
    if let Hop::Router(gw, _) = hop
        && gw.is_ipv4() != route.dest.addr().is_ipv4()
    {
        return Err(PlatformError::Os(format!(
            "route {}: gateway family differs",
            route.dest
        )));
    }
    let h = connect()?;
    if let Hop::Link(i) = hop {
        up(&h, i, route.iface()).await?;
    }
    let parts = halves(route.dest);
    for (n, dest) in parts.iter().enumerate() {
        if let Err(e) = add_one(&h, *dest, hop, route.iface()).await {
            for done in parts[..n].iter().rev() {
                let _ = remove_one(&h, *done, hop).await;
            }
            return Err(e);
        }
    }
    Ok(())
}

async fn add_one(h: &Handle, dest: IpNet, hop: Hop, iface: &str) -> Result<()> {
    let mut r = h.route().add(route_message(dest, hop)?).execute().await;
    // B9: a new tun inherits `default.disable_ipv6=1`; the uplink may still
    // carry IPv6, so the blackhole must go in: turn IPv6 on for our tun.
    if let Err(e) = &r
        && errno(e) == Some(libc::EACCES)
        && dest.addr().is_ipv6()
        && matches!(hop, Hop::Link(_))
    {
        enable_ipv6(iface)?;
        r = h.route().add(route_message(dest, hop)?).execute().await;
    }
    match r {
        Ok(()) => Ok(()),
        Err(e) if errno(&e) == Some(libc::EEXIST) => {
            Err(PlatformError::AlreadyExists(format!("route {dest}")))
        }
        Err(e) => Err(os(&format!("add route {dest}"), &e)),
    }
}

/// Not journalled: the setting dies with the tun.
fn enable_ipv6(iface: &str) -> Result<()> {
    if iface.contains('/') || iface.starts_with('.') {
        return Err(PlatformError::NoSuchInterface(iface.into()));
    }
    let path = format!("/proc/sys/net/ipv6/conf/{iface}/disable_ipv6");
    std::fs::write(&path, "0").map_err(|e| PlatformError::Os(format!("{path}: {e}")))
}

pub(crate) async fn remove_route(route: &Route) -> Result<()> {
    let Some(hop) = hop(&route.via) else {
        return Ok(());
    };
    let h = connect()?;
    let mut first = Ok(());
    for dest in halves(route.dest) {
        let r = remove_one(&h, dest, hop).await;
        if first.is_ok() {
            first = r;
        }
    }
    first
}

async fn remove_one(h: &Handle, dest: IpNet, hop: Hop) -> Result<()> {
    match h.route().del(route_message(dest, hop)?).execute().await {
        Err(e) if !matches!(errno(&e), Some(libc::ESRCH | libc::ENODEV)) => {
            Err(os(&format!("remove route {dest}"), &e))
        }
        _ => Ok(()),
    }
}

/// An IPv4 default route of the main table with a router.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Candidate {
    pub index: u32,
    pub router: Ipv4Addr,
    pub metric: u32,
}

pub(crate) async fn default_candidates() -> Result<Vec<Candidate>> {
    let h = connect()?;
    let mut routes = h
        .route()
        .get(RouteMessageBuilder::<Ipv4Addr>::new().build())
        .execute();
    let mut out = Vec::new();
    while let Some(m) = routes
        .try_next()
        .await
        .map_err(|e| os("routing table", &e))?
    {
        out.extend(candidate(&m));
    }
    Ok(out)
}

pub(crate) fn candidate(m: &RouteMessage) -> Option<Candidate> {
    if m.header.destination_prefix_length != 0 || m.header.kind != RouteType::Unicast {
        return None;
    }
    let mut table = u32::from(m.header.table);
    let (mut router, mut index, mut metric) = (None, None, 0);
    for a in &m.attributes {
        match a {
            RouteAttribute::Table(t) => table = *t,
            RouteAttribute::Gateway(RouteAddress::Inet(g)) => router = Some(*g),
            RouteAttribute::Oif(i) => index = Some(*i),
            RouteAttribute::Priority(p) => metric = *p,
            _ => {}
        }
    }
    (table == u32::from(RouteHeader::RT_TABLE_MAIN)).then_some(())?;
    Some(Candidate {
        index: index?,
        router: router?,
        metric,
    })
}

/// Uplink among candidates already limited to physical interfaces: lowest
/// metric; a tie keeps the previous uplink, else the lowest index.
pub(crate) fn choose(cands: &[(String, Candidate)], previous: Option<&Uplink>) -> Option<Uplink> {
    let uplink = |(iface, c): &(String, Candidate)| Uplink {
        iface: iface.clone(),
        gateway: IpAddr::V4(c.router),
    };
    let best = cands.iter().map(|(_, c)| c.metric).min()?;
    let tied: Vec<&(String, Candidate)> = cands.iter().filter(|(_, c)| c.metric == best).collect();
    if let Some(prev) = previous
        && let Some(c) = tied.iter().find(|c| uplink(c) == *prev)
    {
        return Some(uplink(c));
    }
    tied.iter().min_by_key(|(_, c)| c.index).map(|c| uplink(c))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cand(index: u32, router: [u8; 4], metric: u32) -> Candidate {
        Candidate {
            index,
            router: router.into(),
            metric,
        }
    }

    fn named(c: &[(&str, Candidate)]) -> Vec<(String, Candidate)> {
        c.iter().map(|(n, c)| ((*n).to_owned(), *c)).collect()
    }

    #[test]
    fn uplink_lowest_metric_wins() {
        let c = named(&[
            ("wlan0", cand(3, [10, 0, 0, 1], 600)),
            ("eth0", cand(2, [192, 168, 1, 1], 100)),
        ]);
        let up = choose(&c, None).unwrap();
        assert_eq!(up.iface, "eth0");
        assert_eq!(up.gateway, IpAddr::from([192, 168, 1, 1]));
        assert_eq!(choose(&[], None), None);
    }

    #[test]
    fn uplink_tie_sticks_then_lowest_index() {
        let c = named(&[
            ("eth1", cand(4, [10, 1, 0, 1], 100)),
            ("eth0", cand(2, [10, 0, 0, 1], 100)),
        ]);
        assert_eq!(choose(&c, None).unwrap().iface, "eth0");
        let prev = Uplink {
            iface: "eth1".into(),
            gateway: IpAddr::from([10, 1, 0, 1]),
        };
        assert_eq!(choose(&c, Some(&prev)).unwrap().iface, "eth1");
        // A previous uplink with a worse metric loses.
        let c2 = named(&[
            ("eth1", cand(4, [10, 1, 0, 1], 200)),
            ("eth0", cand(2, [10, 0, 0, 1], 100)),
        ]);
        assert_eq!(choose(&c2, Some(&prev)).unwrap().iface, "eth0");
    }

    #[test]
    fn candidate_needs_main_default_with_router() {
        let base = |dest: Ipv4Addr, len: u8| {
            RouteMessageBuilder::<Ipv4Addr>::new()
                .destination_prefix(dest, len)
                .output_interface(2)
        };
        let gw = Ipv4Addr::new(192, 168, 1, 1);
        let m = base(Ipv4Addr::UNSPECIFIED, 0)
            .gateway(gw)
            .priority(100)
            .build();
        assert_eq!(candidate(&m), Some(cand(2, [192, 168, 1, 1], 100)));
        // No router (default into a tun), not a default, other table.
        assert_eq!(candidate(&base(Ipv4Addr::UNSPECIFIED, 0).build()), None);
        assert_eq!(
            candidate(&base(Ipv4Addr::new(10, 0, 0, 0), 8).gateway(gw).build()),
            None
        );
        let other = base(Ipv4Addr::UNSPECIFIED, 0)
            .gateway(gw)
            .table_id(100)
            .build();
        assert_eq!(candidate(&other), None);
    }

    #[test]
    fn route_message_is_exact() {
        let m = route_message("10.1.0.0/16".parse().unwrap(), Hop::Link(7)).unwrap();
        assert_eq!(m.header.destination_prefix_length, 16);
        assert_eq!(m.header.scope, RouteScope::Link);
        assert!(m.attributes.contains(&RouteAttribute::Oif(7)));
        let pin = route_message(
            "192.0.2.7/32".parse().unwrap(),
            Hop::Router(IpAddr::from([10, 0, 0, 1]), 2),
        )
        .unwrap();
        assert_eq!(pin.header.scope, RouteScope::Universe);
        assert!(
            pin.attributes
                .contains(&RouteAttribute::Gateway(RouteAddress::Inet(Ipv4Addr::new(
                    10, 0, 0, 1
                ))))
        );
    }
}
