use std::fmt;
use std::net::IpAddr;

use ipnet::IpNet;
use serde::{Deserialize, Serialize};

/// An address the Daemon puts on an interface (Tunnel VIP).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct Address {
    pub iface: String,
    pub addr: IpNet,
    /// Point-to-point peer, when the Engine reports one.
    pub peer: Option<IpAddr>,
}

/// A route the Daemon installs. Covers Tunnel routes, the IPv6 blackhole
/// (`::/0` into the Tunnel interface) and the Gateway host pin (via the uplink).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct Route {
    pub dest: IpNet,
    pub via: RouteVia,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum RouteVia {
    /// Straight into an interface, e.g. a Tunnel's tun/utun.
    Interface { iface: String },
    /// Through a next hop on an interface, e.g. the uplink router for a Gateway pin.
    Gateway { addr: IpAddr, iface: String },
}

impl Route {
    /// Host route to a Gateway through the uplink router, so Tunnel traffic
    /// to the Gateway itself never enters a Tunnel.
    pub fn gateway_pin(gateway: IpAddr, uplink: &Uplink) -> Self {
        Self {
            dest: IpNet::from(gateway),
            via: RouteVia::Gateway {
                addr: uplink.gateway,
                iface: uplink.iface.clone(),
            },
        }
    }

    pub fn iface(&self) -> &str {
        match &self.via {
            RouteVia::Interface { iface } | RouteVia::Gateway { iface, .. } => iface,
        }
    }
}

/// DNS for one interface: macOS SCDynamicStore service, Linux resolved link.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DnsConfig {
    pub iface: String,
    pub servers: Vec<IpAddr>,
    pub scope: DnsScope,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum DnsScope {
    /// Full tunnel: primary resolver (macOS `OverridePrimary`, resolved `~.` + default-route).
    Primary,
    /// Split Tunnel: only these domains (macOS `SupplementalMatchDomains`, resolved match-domains).
    Match { domains: Vec<String> },
}

/// The primary physical interface and its router; Gateway pins go through it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Uplink {
    pub iface: String,
    pub gateway: IpAddr,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InterfaceInfo {
    pub name: String,
    pub addrs: Vec<IpNet>,
    /// Created by the Daemon for a Tunnel.
    pub tunnel: bool,
}

/// One thing the Daemon applied, as plain data. A later process can revert it
/// with [`crate::Platform::revert`] after reading it back from the journal (V1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum Applied {
    Tun { name: String },
    Address(Address),
    Route(Route),
    Dns { iface: String },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PlatformError {
    NoSuchInterface(String),
    AlreadyExists(String),
    /// The OS cannot do this here, e.g. split DNS without systemd-resolved.
    Unsupported(String),
    Os(String),
}

impl fmt::Display for PlatformError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NoSuchInterface(name) => write!(f, "no such interface: {name}"),
            Self::AlreadyExists(what) => write!(f, "already exists: {what}"),
            Self::Unsupported(what) => write!(f, "unsupported: {what}"),
            Self::Os(msg) => write!(f, "os error: {msg}"),
        }
    }
}

impl std::error::Error for PlatformError {}
