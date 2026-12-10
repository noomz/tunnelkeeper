//! FortiClient XML export → connections. Walks only the element paths
//! named here, never `auth_data` or `password` (§C.secret). DTDs are
//! refused by the parser.

use std::net::Ipv4Addr;

use ipnet::{IpNet, Ipv4Net};
use roxmltree::{Document, Node};

use crate::forti::{Conn, Ipsec, Kind, split_list};
use crate::{Unreadable, mask_prefix};

pub(crate) fn read(bytes: &[u8]) -> Result<Vec<Conn>, Unreadable> {
    let text = std::str::from_utf8(bytes)
        .map_err(|_| Unreadable("the FortiClient XML is not UTF-8".into()))?;
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    let doc = Document::parse(text).map_err(|e| Unreadable(format!("not XML: {e}")))?;
    let mut out = Vec::new();
    for n in doc.descendants().filter(|n| n.has_tag_name("connection")) {
        let Some(kind) = n
            .parent_element()
            .filter(|p| p.has_tag_name("connections"))
            .and_then(|p| p.parent_element())
        else {
            continue;
        };
        if kind.has_tag_name("sslvpn") {
            out.push(ssl(n));
        } else if kind.has_tag_name("ipsecvpn") {
            out.push(ipsec(n));
        }
    }
    if out.is_empty() {
        return Err(Unreadable(
            "no <sslvpn> or <ipsecvpn> connection found".into(),
        ));
    }
    Ok(out)
}

fn child<'a, 'i>(n: Node<'a, 'i>, name: &str) -> Option<Node<'a, 'i>> {
    n.children().find(|c| c.has_tag_name(name))
}

fn text(n: Node<'_, '_>, path: &[&str]) -> Option<String> {
    let mut cur = n;
    for p in path {
        cur = child(cur, p)?;
    }
    let t = cur.text()?.trim();
    (!t.is_empty()).then(|| t.to_owned())
}

fn flag(n: Node<'_, '_>, path: &[&str]) -> bool {
    matches!(text(n, path).as_deref(), Some("1" | "true" | "yes"))
}

fn int(n: Node<'_, '_>, path: &[&str]) -> Option<i64> {
    text(n, path)?.parse().ok()
}

fn proposals(n: Option<Node<'_, '_>>) -> Vec<String> {
    n.and_then(|n| child(n, "proposals"))
        .map(|p| {
            p.children()
                .filter(|c| c.has_tag_name("proposal"))
                .filter_map(|c| {
                    c.text()
                        .map(str::trim)
                        .filter(|t| !t.is_empty())
                        .map(str::to_owned)
                })
                .collect()
        })
        .unwrap_or_default()
}

fn name(n: Node<'_, '_>) -> String {
    text(n, &["name"]).unwrap_or_else(|| "imported".into())
}

fn ssl(n: Node<'_, '_>) -> Conn {
    let mut c = Conn::new(
        name(n),
        Kind::Ssl {
            server: text(n, &["server"]),
            sso: flag(n, &["sso_enabled"]),
        },
    );
    c.username = text(n, &["username"]);
    c
}

fn ipsec(n: Node<'_, '_>) -> Conn {
    let name = name(n);
    let path = |k: &str| format!("ipsecvpn.{name}.{k}");
    let mut notes = Vec::new();
    let mut errors = Vec::new();
    let ike = child(n, "ike_settings");
    let esp = child(n, "ipsec_settings");
    let ike_text = |p: &[&str]| ike.and_then(|i| text(i, p));
    let esp_text = |p: &[&str]| esp.and_then(|i| text(i, p));

    if let Some(method) = ike_text(&["authentication_method"])
        && !method.eq_ignore_ascii_case("preshared key")
    {
        errors.push((
            path("ike_settings.authentication_method"),
            format!("`{method}` is not supported in v1; Profiles use a pre-shared key"),
        ));
    }
    let mut routes = Vec::new();
    let networks = esp
        .and_then(|e| child(e, "remote_networks"))
        .into_iter()
        .flat_map(|r| r.children().filter(|c| c.has_tag_name("network")));
    for (i, net) in networks.enumerate() {
        let addr = text(net, &["addr"]).and_then(|a| a.parse::<Ipv4Addr>().ok());
        let prefix = text(net, &["mask"])
            .and_then(|m| m.parse::<Ipv4Addr>().ok())
            .and_then(mask_prefix);
        match (addr, prefix) {
            (Some(_), Some(0)) => {}
            (Some(addr), Some(prefix)) => {
                let net = IpNet::V4(Ipv4Net::new(addr, prefix).expect("prefix ≤ 32").trunc());
                if !routes.contains(&net) {
                    routes.push(net);
                }
            }
            _ => errors.push((
                path(&format!("ipsec_settings.remote_networks.network[{i}]")),
                "expected an IPv4 addr and netmask".into(),
            )),
        }
    }
    if esp
        .and_then(|e| child(e, "ipv4_split_exclude_networks"))
        .is_some_and(|x| x.children().any(|c| c.is_element()))
    {
        notes.push("`ipv4_split_exclude_networks` not imported: set `exclude` by hand".into());
    }
    let esp_life_s = match esp_text(&["key_life_type"])
        .map(|t| t.to_ascii_lowercase())
        .as_deref()
    {
        None | Some("seconds") => esp.and_then(|e| int(e, &["key_life_seconds"])),
        Some("both") => {
            notes.push("phase 2 kilobyte lifetime not imported; the seconds lifetime is".into());
            esp.and_then(|e| int(e, &["key_life_seconds"]))
        }
        Some(_) => {
            notes.push("phase 2 lifetime is in kilobytes only: not imported".into());
            None
        }
    };
    let mut c = Conn::new(
        name.clone(),
        Kind::Ipsec(Box::new(Ipsec {
            server: ike_text(&["server"]),
            ike_version: ike.and_then(|i| int(i, &["version"])),
            mode: ike_text(&["mode"]),
            xauth: ike.is_some_and(|i| flag(i, &["xauth", "enabled"])),
            p1: proposals(ike),
            p1_dh: ike_text(&["dhgroup"])
                .map(|g| split_list(&g))
                .unwrap_or_default(),
            p2: proposals(esp),
            pfs: esp.is_some_and(|e| flag(e, &["pfs"])),
            p2_dh: esp_text(&["dhgroup"])
                .map(|g| split_list(&g))
                .unwrap_or_default(),
            ike_life_s: ike.and_then(|i| int(i, &["key_life"])),
            esp_life_s,
            local_id: ike_text(&["localid"]),
            fragmentation: ike
                .and_then(|i| int(i, &["enable_ike_fragmentation"]))
                .map(|n| n != 0),
            routes,
        })),
    );
    c.username = ike_text(&["xauth", "username"]);
    c.notes = notes;
    c.errors = errors;
    c
}
