//! FortiClient macOS `vpn.plist` → connections. Only the settings keys
//! listed in [`Entry`] are deserialized; `AuthInfo`, passwords and proxy
//! credentials are skipped unread (§C.secret).

use std::collections::BTreeMap;

use serde::Deserialize;
use serde::de::IgnoredAny;

use crate::Unreadable;
use crate::forti::{Conn, Ipsec, Kind, split_list};

#[derive(Deserialize)]
struct Root {
    #[serde(rename = "Profiles", default)]
    profiles: BTreeMap<String, Entry>,
}

/// A plist value we read as an int or a string, whatever FortiClient used.
#[derive(Deserialize, Default)]
#[serde(untagged)]
enum Scalar {
    Int(i64),
    Bool(bool),
    Str(String),
    Other(IgnoredAny),
    #[serde(skip)]
    #[default]
    Missing,
}

impl Scalar {
    fn int(&self) -> Option<i64> {
        match self {
            Scalar::Int(n) => Some(*n),
            Scalar::Bool(b) => Some(i64::from(*b)),
            Scalar::Str(s) => s.trim().parse().ok(),
            _ => None,
        }
    }

    fn text(&self) -> Option<String> {
        match self {
            Scalar::Str(s) if !s.trim().is_empty() => Some(s.trim().to_owned()),
            Scalar::Int(n) => Some(n.to_string()),
            _ => None,
        }
    }
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct Entry {
    #[serde(rename = "Name")]
    name: Scalar,
    /// 0 SSL, 1 IPsec.
    #[serde(rename = "VpnType")]
    vpn_type: Scalar,
    #[serde(rename = "Server")]
    server: Scalar,
    #[serde(rename = "ServerPort")]
    server_port: Scalar,
    #[serde(rename = "EnableCustomPort")]
    custom_port: Scalar,
    #[serde(rename = "User")]
    user: Scalar,
    #[serde(rename = "SSOEnabled")]
    sso: Scalar,
    #[serde(rename = "IKEVersion")]
    ike_version: Scalar,
    #[serde(rename = "ExchangeMode")]
    exchange_mode: Scalar,
    /// 0 pre-shared key; else a certificate.
    #[serde(rename = "AuthMethod")]
    auth_method: Scalar,
    #[serde(rename = "EnableXAuth")]
    xauth: Scalar,
    #[serde(rename = "Phase1Proposals")]
    p1: Scalar,
    #[serde(rename = "Phase1DHGroupNew")]
    p1_dh_list: Scalar,
    #[serde(rename = "Phase1DHGroup")]
    p1_dh: Scalar,
    #[serde(rename = "Phase1KeyLifeSec")]
    p1_life: Scalar,
    #[serde(rename = "Phase2Proposals")]
    p2: Scalar,
    #[serde(rename = "Phase2PFSEnabled")]
    pfs: Scalar,
    #[serde(rename = "Phase2DHGroup")]
    p2_dh: Scalar,
    #[serde(rename = "Phase2KeyLifeType")]
    p2_life_type: Scalar,
    #[serde(rename = "Phase2KeyLifeSec")]
    p2_life: Scalar,
    #[serde(rename = "LocalID")]
    local_id: Scalar,
    #[serde(rename = "EnableIkeFragmentation")]
    fragmentation: Scalar,
    #[serde(rename = "RemoteNetAddress")]
    remote_net: Scalar,
    #[serde(rename = "IPv4SplitExcludeNetworks")]
    split_exclude: Scalar,
    #[serde(rename = "DNS")]
    dns: Scalar,
}

pub(crate) fn read(bytes: &[u8]) -> Result<Vec<Conn>, Unreadable> {
    let root: Root = plist::from_bytes(bytes)
        .map_err(|e| Unreadable(format!("not a FortiClient vpn.plist: {e}")))?;
    if root.profiles.is_empty() {
        return Err(Unreadable("the plist holds no FortiClient Profiles".into()));
    }
    Ok(root
        .profiles
        .into_iter()
        .map(|(k, e)| conn(&k, e))
        .collect())
}

fn conn(key: &str, e: Entry) -> Conn {
    let name = e.name.text().unwrap_or_else(|| key.to_owned());
    let path = |k: &str| format!("Profiles.{key}.{k}");
    let kind = match e.vpn_type.int() {
        Some(0) => Kind::Ssl {
            server: e.server.text().map(|host| {
                match e
                    .server_port
                    .int()
                    .filter(|_| e.custom_port.int() == Some(1))
                {
                    Some(port) if host.contains(':') => format!("[{host}]:{port}"),
                    Some(port) => format!("{host}:{port}"),
                    None => host,
                }
            }),
            sso: e.sso.int() == Some(1),
        },
        Some(1) => return ipsec(name, &e, &path),
        other => {
            let mut c = Conn::new(
                name,
                Kind::Ssl {
                    server: None,
                    sso: false,
                },
            );
            c.errors.push((
                path("VpnType"),
                format!("unknown VPN type {other:?}: expected 0 (SSL) or 1 (IPsec)"),
            ));
            return c;
        }
    };
    let mut c = Conn::new(name, kind);
    c.username = e.user.text();
    c
}

fn ipsec(name: String, e: &Entry, path: &dyn Fn(&str) -> String) -> Conn {
    let mut notes = Vec::new();
    let mut errors = Vec::new();
    if let Some(n) = e.auth_method.int().filter(|n| *n != 0) {
        errors.push((
            path("AuthMethod"),
            format!("certificate authentication ({n}) is not supported in v1; Profiles use a pre-shared key"),
        ));
    }
    let p1_dh = match e.p1_dh_list.text() {
        Some(list) => split_list(&list),
        None => e.p1_dh.text().into_iter().collect(),
    };
    let esp_life_s = match e
        .p2_life_type
        .text()
        .map(|t| t.to_ascii_lowercase())
        .as_deref()
    {
        None | Some("seconds") => e.p2_life.int(),
        Some("both") => {
            notes.push("phase 2 kilobyte lifetime not imported; the seconds lifetime is".into());
            e.p2_life.int()
        }
        Some(_) => {
            notes.push("phase 2 lifetime is in kilobytes only: not imported".into());
            None
        }
    };
    for (key, value, instead) in [
        ("RemoteNetAddress", &e.remote_net, "routes"),
        ("IPv4SplitExcludeNetworks", &e.split_exclude, "exclude"),
        ("DNS", &e.dns, "dns_servers"),
    ] {
        if value.text().is_some() {
            notes.push(format!("`{key}` not imported: set `{instead}` by hand"));
        }
    }
    let pairs = |s: &Scalar| -> Vec<String> {
        s.text()
            .map(|t| {
                t.split(',')
                    .map(str::trim)
                    .filter(|p| !p.is_empty())
                    .map(str::to_owned)
                    .collect()
            })
            .unwrap_or_default()
    };
    let mut c = Conn::new(
        name,
        Kind::Ipsec(Box::new(Ipsec {
            server: e.server.text(),
            ike_version: e.ike_version.int(),
            mode: e.exchange_mode.text(),
            xauth: e.xauth.int() == Some(1),
            p1: pairs(&e.p1),
            p1_dh,
            p2: pairs(&e.p2),
            pfs: e.pfs.int() == Some(1),
            p2_dh: e.p2_dh.text().into_iter().collect(),
            ike_life_s: e.p1_life.int(),
            esp_life_s,
            local_id: e.local_id.text(),
            fragmentation: e.fragmentation.int().map(|n| n != 0),
            routes: Vec::new(),
        })),
    );
    c.username = e.user.text();
    c.notes = notes;
    c.errors = errors;
    c
}
