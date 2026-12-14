//! The typed Profile and the checks on its common keys (§C.profile).

use std::net::IpAddr;

use ipnet::IpNet;
use toml::{Table, Value};

use crate::host::{check_domain, check_host, server_host};
use crate::walk::{Errors, Fields, Invalid, expected, join};
use crate::{SCHEMA_VERSION, ipsec, openvpn};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Protocol {
    Ipsec,
    Openvpn,
    Globalprotect,
    FortiSsl,
}

impl Protocol {
    pub const ALL: [Protocol; 4] = [
        Protocol::Ipsec,
        Protocol::Openvpn,
        Protocol::Globalprotect,
        Protocol::FortiSsl,
    ];

    /// The `protocol` value, which is also the name of its table.
    pub fn as_str(self) -> &'static str {
        match self {
            Protocol::Ipsec => "ipsec",
            Protocol::Openvpn => "openvpn",
            Protocol::Globalprotect => "globalprotect",
            Protocol::FortiSsl => "forti_ssl",
        }
    }

    fn parse(s: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|p| p.as_str() == s)
    }
}

/// `ipv6_leak`: what an IPv4-only Full tunnel does with IPv6 (§C.route).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Ipv6Leak {
    #[default]
    Block,
    Allow,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Profile {
    /// Replaces pushed routes when set.
    pub routes: Option<Vec<IpNet>>,
    pub exclude: Vec<IpNet>,
    /// Replaces pushed DNS servers when set.
    pub dns_servers: Option<Vec<IpAddr>>,
    /// Lowercased.
    pub dns_domains: Vec<String>,
    pub ipv6_leak: Ipv6Leak,
    /// Read by the GUI only.
    pub autoconnect: bool,
    pub settings: Settings,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Settings {
    Ipsec(Ipsec),
    Openvpn(Openvpn),
    Globalprotect(Globalprotect),
    FortiSsl(FortiSsl),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ipsec {
    /// Top-level `gateway`: only IPsec Profiles carry one.
    pub gateway: String,
    pub ike: Ike,
    /// Exactly as written: order and duplicates kept (V16).
    pub ike_proposals: Vec<String>,
    pub esp_proposals: Vec<String>,
    /// None: the local IP address.
    pub local_id: Option<String>,
    /// None: any.
    pub remote_id: Option<String>,
    pub dpd_s: Option<u32>,
    pub ike_lifetime_s: Option<u32>,
    pub esp_lifetime_s: Option<u32>,
    /// None: [`Ipsec::fragmentation_or_default`] picks by IKE version.
    pub fragmentation: Option<Fragmentation>,
}

impl Ipsec {
    /// What charon gets (§C.profile T57): unset → IKEv1 `no` (FortiClient
    /// sends IKEv1 whole; FortiGate dropped fragments, B47), IKEv2 `yes`
    /// (charon's default, RFC 7383).
    pub fn fragmentation_or_default(&self) -> Fragmentation {
        self.fragmentation.unwrap_or(match self.ike {
            Ike::V1(_) => Fragmentation::No,
            Ike::V2 => Fragmentation::Yes,
        })
    }
}

/// `[ipsec] fragmentation`, with strongSwan's swanctl meaning.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Fragmentation {
    Yes,
    Accept,
    /// IKEv1 only.
    Force,
    No,
}

impl Fragmentation {
    pub fn as_str(self) -> &'static str {
        match self {
            Fragmentation::Yes => "yes",
            Fragmentation::Accept => "accept",
            Fragmentation::Force => "force",
            Fragmentation::No => "no",
        }
    }
}

/// `ike` with its `mode`; `auth` follows from it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ike {
    V1(IkeMode),
    V2,
}

impl Ike {
    pub fn auth(self) -> &'static str {
        match self {
            Ike::V1(_) => "psk+xauth",
            Ike::V2 => "psk+eap",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IkeMode {
    Aggressive,
    Main,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Openvpn {
    /// The filtered `.ovpn` body, exactly as written.
    pub config: String,
    /// Its `remote` lines, in order.
    pub remotes: Vec<Remote>,
    /// The Tunnel needs a client certificate + key, prompted at connect
    /// (never in the Profile, V15).
    pub client_cert: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Remote {
    pub host: String,
    pub port: Option<u16>,
    pub proto: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Globalprotect {
    pub portal: String,
    /// Gateway pin; None: openconnect picks one at connect.
    pub gateway: Option<String>,
    pub hip: bool,
    pub server_cert_sha256: Option<String>,
    /// The Tunnel needs a client certificate + key, prompted at connect.
    pub client_cert: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FortiSsl {
    pub gateway: String,
    pub realm: Option<String>,
    pub server_cert_sha256: Option<String>,
    /// The Tunnel needs a client certificate + key, prompted at connect.
    pub client_cert: bool,
    /// SAML login: the Client returns the `SVPNCOOKIE`; no password prompt.
    pub saml: bool,
    /// SAML in the default browser (T46): the Gateway redirects to `127.0.0.1:8020`. Needs `saml`.
    pub saml_browser: bool,
}

impl Profile {
    pub fn protocol(&self) -> Protocol {
        match self.settings {
            Settings::Ipsec(_) => Protocol::Ipsec,
            Settings::Openvpn(_) => Protocol::Openvpn,
            Settings::Globalprotect(_) => Protocol::Globalprotect,
            Settings::FortiSsl(_) => Protocol::FortiSsl,
        }
    }

    /// Gateway hosts the Profile names, first use first, no repeats: the
    /// IPsec `gateway`, OpenVPN `remote` hosts, the GP portal and pin, the
    /// Forti SSL gateway.
    pub fn gateways(&self) -> Vec<String> {
        let hosts: Vec<&str> = match &self.settings {
            Settings::Ipsec(s) => vec![s.gateway.as_str()],
            Settings::Openvpn(s) => s.remotes.iter().map(|r| r.host.as_str()).collect(),
            Settings::Globalprotect(s) => std::iter::once(&s.portal)
                .chain(&s.gateway)
                .filter_map(|server| server_host(server).ok())
                .collect(),
            Settings::FortiSsl(s) => server_host(&s.gateway).into_iter().collect(),
        };
        let mut out: Vec<String> = Vec::new();
        for host in hosts {
            if !out.iter().any(|h| h == host) {
                out.push(host.to_owned());
            }
        }
        out
    }
}

pub(crate) fn validate(text: &str) -> Result<Profile, Vec<Invalid>> {
    let table: Table = match text.parse() {
        Ok(table) => table,
        Err(e) => return Err(vec![parse_error(text, &e)]),
    };
    let mut errs = Errors::default();
    let profile = read(&table, &mut errs);
    match profile {
        Some(profile) if errs.is_empty() => Ok(profile),
        _ => Err(errs.0),
    }
}

fn parse_error(text: &str, e: &toml::de::Error) -> Invalid {
    let line = e.span().map(|span| {
        let end = span.start.min(text.len());
        text.as_bytes()[..end]
            .iter()
            .filter(|&&b| b == b'\n')
            .count()
            + 1
    });
    let path = line.map_or_else(|| "toml".to_owned(), |n| format!("line {n}"));
    Invalid::new(path, e.message().trim())
}

fn read(table: &Table, errs: &mut Errors) -> Option<Profile> {
    let mut f = Fields::new("", table);
    match f.raw("version") {
        None => errs.add("version", "required: version = 1"),
        Some(Value::Integer(SCHEMA_VERSION)) => {}
        Some(Value::Integer(n)) => errs.add(
            "version",
            format!("unsupported version {n}; this build reads version {SCHEMA_VERSION}"),
        ),
        Some(v) => errs.add("version", expected("an integer", v)),
    }
    let protocol = f.required_str("protocol", errs).and_then(|s| {
        let p = Protocol::parse(s);
        if p.is_none() {
            errs.add(
                "protocol",
                format!(
                    "unknown protocol `{s}`; expected ipsec, openvpn, globalprotect or forti_ssl"
                ),
            );
        }
        p
    });
    let tables: Vec<(Protocol, Option<&Table>)> = Protocol::ALL
        .into_iter()
        .filter(|p| table.contains_key(p.as_str()))
        .map(|p| (p, f.table(p.as_str(), errs)))
        .collect();
    let chosen = choose(protocol, &tables, errs);

    let gateway = f.str("gateway", errs);
    let declared = protocol.or(chosen.map(|(p, _)| p));
    let gateway = match (declared, gateway) {
        (Some(Protocol::Ipsec), None) => {
            errs.add("gateway", "required for protocol = \"ipsec\"");
            None
        }
        (Some(Protocol::Ipsec) | None, Some(g)) => match check_host(g) {
            Ok(()) => Some(g.to_owned()),
            Err(m) => {
                errs.add("gateway", m);
                None
            }
        },
        (Some(p), Some(_)) => {
            let instead = match p {
                Protocol::Openvpn => "`remote` lines in [openvpn].config",
                Protocol::Globalprotect => "[globalprotect].portal and .gateway",
                _ => "[forti_ssl].gateway",
            };
            errs.add(
                "gateway",
                format!("only for ipsec; this Profile uses {instead}"),
            );
            None
        }
        (_, None) => None,
    };

    let routes = nets(&mut f, "routes", errs);
    let exclude = nets(&mut f, "exclude", errs).unwrap_or_default();
    let dns_servers = f.str_list("dns_servers", errs).map(|items| {
        items
            .into_iter()
            .filter_map(|(path, s)| match s.parse::<IpAddr>() {
                Ok(ip) => Some(ip),
                Err(_) => {
                    errs.add(path, format!("`{s}` is not an IP address"));
                    None
                }
            })
            .collect()
    });
    let dns_domains = f
        .str_list("dns_domains", errs)
        .unwrap_or_default()
        .into_iter()
        .filter_map(|(path, s)| match check_domain(s) {
            Ok(()) => Some(s.to_ascii_lowercase()),
            Err(m) => {
                errs.add(path, m);
                None
            }
        })
        .collect();
    let ipv6_leak = match f.str("ipv6_leak", errs) {
        None | Some("block") => Ipv6Leak::Block,
        Some("allow") => Ipv6Leak::Allow,
        Some(other) => {
            errs.add(
                "ipv6_leak",
                format!("`{other}`: expected \"block\" or \"allow\""),
            );
            Ipv6Leak::Block
        }
    };
    let autoconnect = f.bool("autoconnect", errs).unwrap_or(false);
    f.finish(errs);

    let settings = match chosen? {
        (Protocol::Ipsec, t) => Settings::Ipsec(ipsec::read(t, gateway, errs)?),
        (Protocol::Openvpn, t) => Settings::Openvpn(openvpn::read(t, errs)?),
        (Protocol::Globalprotect, t) => Settings::Globalprotect(globalprotect(t, errs)?),
        (Protocol::FortiSsl, t) => Settings::FortiSsl(forti_ssl(t, errs)?),
    };
    Some(Profile {
        routes,
        exclude,
        dns_servers,
        dns_domains,
        ipv6_leak,
        autoconnect,
        settings,
    })
}

/// Exactly one protocol table, named by `protocol`.
fn choose<'a>(
    protocol: Option<Protocol>,
    tables: &[(Protocol, Option<&'a Table>)],
    errs: &mut Errors,
) -> Option<(Protocol, &'a Table)> {
    let found = |p: Protocol| tables.iter().find(|(q, _)| *q == p).map(|(_, t)| *t);
    match (protocol, tables) {
        (_, []) => {
            errs.add(
                "protocol",
                "no protocol table: add exactly one of [ipsec], [openvpn], [globalprotect], [forti_ssl]",
            );
            None
        }
        (Some(p), _) => {
            for (q, _) in tables.iter().filter(|(q, _)| *q != p) {
                let msg = format!(
                    "protocol is \"{}\"; a Profile has exactly one protocol table",
                    p.as_str()
                );
                errs.add(q.as_str(), msg);
            }
            match found(p) {
                Some(t) => t.map(|t| (p, t)),
                None => {
                    errs.add(
                        "protocol",
                        format!("protocol = \"{0}\" needs a [{0}] table", p.as_str()),
                    );
                    None
                }
            }
        }
        (None, [(p, t)]) => t.map(|t| (*p, t)),
        (None, _) => {
            errs.add("protocol", "more than one protocol table");
            None
        }
    }
}

/// CIDR list with host bits clear.
fn nets(f: &mut Fields<'_>, key: &str, errs: &mut Errors) -> Option<Vec<IpNet>> {
    let items = f.str_list(key, errs)?;
    Some(
        items
            .into_iter()
            .filter_map(|(path, s)| match s.parse::<IpNet>() {
                Ok(net) if net == net.trunc() => Some(net),
                Ok(net) => {
                    errs.add(
                        path,
                        format!("`{s}` has host bits set; did you mean `{}`?", net.trunc()),
                    );
                    None
                }
                Err(_) => {
                    errs.add(path, format!("`{s}` is not a CIDR such as 10.0.0.0/8"));
                    None
                }
            })
            .collect(),
    )
}

fn server(f: &mut Fields<'_>, key: &str, required: bool, errs: &mut Errors) -> Option<String> {
    let s = if required {
        f.required_str(key, errs)
    } else {
        f.str(key, errs)
    }?;
    match server_host(s) {
        Ok(_) => Some(s.to_owned()),
        Err(m) => {
            errs.add(f.path(key), m);
            None
        }
    }
}

fn cert_pin(f: &mut Fields<'_>, errs: &mut Errors) -> Option<String> {
    let s = f.str("server_cert_sha256", errs)?;
    if s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit()) {
        Some(s.to_owned())
    } else {
        errs.add(
            f.path("server_cert_sha256"),
            "expected 64 hex digits (SHA-256 of the Gateway's DER SubjectPublicKeyInfo)",
        );
        None
    }
}

fn globalprotect(t: &Table, errs: &mut Errors) -> Option<Globalprotect> {
    let mut f = Fields::new(Protocol::Globalprotect.as_str(), t);
    let portal = server(&mut f, "portal", true, errs);
    let gateway = server(&mut f, "gateway", false, errs);
    let hip = f.bool("hip", errs).unwrap_or(false);
    let server_cert_sha256 = cert_pin(&mut f, errs);
    let client_cert = f.bool("client_cert", errs).unwrap_or(false);
    f.finish(errs);
    Some(Globalprotect {
        portal: portal?,
        gateway,
        hip,
        server_cert_sha256,
        client_cert,
    })
}

fn forti_ssl(t: &Table, errs: &mut Errors) -> Option<FortiSsl> {
    let path = Protocol::FortiSsl.as_str();
    let mut f = Fields::new(path, t);
    let gateway = server(&mut f, "gateway", true, errs);
    let realm = f.str("realm", errs).and_then(|r| {
        let ok = (1..=64).contains(&r.len())
            && r.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"._~-".contains(&b));
        if !ok {
            errs.add(
                join(path, "realm"),
                "1 to 64 characters from A-Z a-z 0-9 . _ ~ -",
            );
        }
        ok.then(|| r.to_owned())
    });
    let server_cert_sha256 = cert_pin(&mut f, errs);
    let client_cert = f.bool("client_cert", errs).unwrap_or(false);
    let saml = f.bool("saml", errs).unwrap_or(false);
    let saml_browser = f.bool("saml_browser", errs).unwrap_or(false);
    if saml_browser && !saml {
        errs.add(join(path, "saml_browser"), "needs saml = true");
    }
    f.finish(errs);
    Some(FortiSsl {
        gateway: gateway?,
        realm,
        server_cert_sha256,
        client_cert,
        saml,
        saml_browser,
    })
}
