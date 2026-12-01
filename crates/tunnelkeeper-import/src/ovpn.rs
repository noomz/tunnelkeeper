//! `.ovpn` → `[openvpn]` Profile (§C.profile T17). Lines are read by the
//! validator's own reader, so a conversion sees exactly what validation
//! and openvpn see. Lines this module does not convert pass through for
//! the validator to accept or list.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use ipnet::{IpNet, Ipv4Net, Ipv6Net};
use tunnelkeeper_profile::ovpn::{Item, entries};

use crate::toml_out::Doc;
use crate::{Draft, Field, mask_prefix};

const PATH: &str = "openvpn.config";
/// Directives that only do something on Windows.
const WINDOWS_ONLY: &[&str] = &[
    "block-outside-dns",
    "register-dns",
    "ip-win32",
    "route-method",
    "tap-sleep",
    "win-sys",
];

#[derive(Default)]
struct Net {
    routes: Vec<IpNet>,
    exclude: Vec<IpNet>,
    dns_servers: Vec<IpAddr>,
    dns_domains: Vec<String>,
    /// A `route`/`redirect-gateway` line was mapped.
    routed: bool,
    nopull: bool,
}

enum Route {
    Include(IpNet),
    Exclude(IpNet),
    /// `route remote_host … net_gateway`: the Daemon pins the Gateway host.
    GatewayPin,
}

pub(crate) fn import(text: &str, stem: &str) -> Draft {
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    let mut d = Draft::new(stem);
    let mut lines: Vec<Option<String>> = text.lines().map(|l| Some(l.to_owned())).collect();
    let mut net = Net::default();
    let mut bad_lines = Vec::new();
    for e in entries(text) {
        let n = e.line;
        let at = format!("{PATH}:{n}");
        match e.item {
            Item::Bad(_) => bad_lines.push(n),
            Item::UserMarker(marker) => {
                if marker == "OVPN_ACCESS_SERVER_USERNAME"
                    && let Some(user) = marker_value(e.text, marker)
                {
                    d.offer(Field::Username, user);
                    d.notes.push(format!(
                        "line {n}: Access Server username → keychain offer (Username)"
                    ));
                } else {
                    d.notes
                        .push(format!("line {n}: dropped Access Server line `{marker}`"));
                }
                lines[n - 1] = None;
            }
            Item::Block {
                name,
                body,
                close: Some(close),
            } => {
                if !matches!(name.as_str(), "cert" | "key" | "pkcs12" | "auth-user-pass") {
                    continue;
                }
                // The reader leaves bad lines out of `body`: offering it would
                // hand the keychain a corrupted secret. Name the line, never
                // its content, and keep the block out of the config.
                if let Some(bad) = bad_lines.iter().find(|l| (n + 1..=close).contains(*l)) {
                    drop_lines(&mut lines, n, close);
                    d.error(
                        at,
                        format!("`<{name}>`: line {bad} cannot be read as openvpn reads it (over 255 bytes, control or non-ASCII character); fix it, then import again"),
                    );
                    continue;
                }
                let field = match name.as_str() {
                    "cert" => Field::Cert,
                    "key" => Field::Key,
                    "pkcs12" => Field::Pkcs12,
                    "auth-user-pass" => {
                        let mut it = body.lines();
                        d.offer(Field::Username, it.next().unwrap_or(""));
                        d.offer(Field::Password, it.next().unwrap_or(""));
                        drop_lines(&mut lines, n, close);
                        d.notes.push(format!(
                            "lines {n}-{close}: `<auth-user-pass>` → keychain offers (Username, Password)"
                        ));
                        continue;
                    }
                    _ => continue,
                };
                d.offer(field, body);
                drop_lines(&mut lines, n, close);
                d.notes.push(format!(
                    "lines {n}-{close}: `<{name}>` → keychain offer ({field:?})"
                ));
            }
            Item::Directive { name, args } => {
                let text = e.text;
                let mut moved = |d: &mut Draft, to: &str| {
                    lines[n - 1] = None;
                    d.notes.push(format!("line {n}: `{text}` → {to}"));
                };
                match name.as_str() {
                    "route" | "route-ipv6" => {
                        let parsed = if name == "route" {
                            route(&args)
                        } else {
                            route6(&args)
                        };
                        match parsed {
                            Ok(Route::Include(r)) => {
                                push(&mut net.routes, r);
                                net.routed = true;
                                moved(&mut d, "`routes`");
                            }
                            Ok(Route::Exclude(r)) => {
                                push(&mut net.exclude, r);
                                moved(&mut d, "`exclude`");
                            }
                            Ok(Route::GatewayPin) => {
                                moved(&mut d, "dropped (the Daemon pins the Gateway host)")
                            }
                            Err(m) => {
                                lines[n - 1] = None;
                                d.error(at, m);
                            }
                        }
                    }
                    "redirect-gateway" => {
                        if !args.iter().any(|a| a == "!ipv4") {
                            push(&mut net.routes, "0.0.0.0/0".parse().expect("net"));
                        }
                        if args.iter().any(|a| a == "ipv6") {
                            push(&mut net.routes, "::/0".parse().expect("net"));
                        }
                        net.routed = true;
                        moved(&mut d, "`routes` (default route: Full tunnel)");
                    }
                    "route-nopull" => {
                        net.nopull = true;
                        moved(&mut d, "`routes` and `dns_servers` from this file only");
                    }
                    "dhcp-option" => {
                        let kind = args.first().map(|k| k.to_ascii_uppercase());
                        let value = args.get(1);
                        match (kind.as_deref(), value) {
                            (Some("DNS" | "DNS6"), Some(v)) => match v.parse::<IpAddr>() {
                                Ok(ip) => {
                                    if !net.dns_servers.contains(&ip) {
                                        net.dns_servers.push(ip);
                                    }
                                    moved(&mut d, "`dns_servers`");
                                }
                                Err(_) => {
                                    lines[n - 1] = None;
                                    d.error(
                                        at,
                                        format!("`dhcp-option DNS`: `{v}` is not an IP address"),
                                    );
                                }
                            },
                            (
                                Some("DOMAIN" | "DOMAIN-SEARCH" | "ADAPTER_DOMAIN_SUFFIX"),
                                Some(v),
                            ) => {
                                let v = v.to_ascii_lowercase();
                                if !net.dns_domains.contains(&v) {
                                    net.dns_domains.push(v);
                                }
                                moved(&mut d, "`dns_domains`");
                            }
                            _ => moved(&mut d, "dropped (Windows-only DHCP option)"),
                        }
                    }
                    n if WINDOWS_ONLY.contains(&n) => moved(&mut d, "dropped (Windows-only)"),
                    "setenv"
                        if args.len() == 2
                            && args[0].eq_ignore_ascii_case("opt")
                            && WINDOWS_ONLY.contains(&args[1].as_str()) =>
                    {
                        moved(&mut d, "dropped (Windows-only)")
                    }
                    "auth-user-pass" if !args.is_empty() => {
                        lines[n - 1] = Some("auth-user-pass".into());
                        d.notes.push(format!(
                            "line {n}: `auth-user-pass` file not read; the username and password come from the keychain or a prompt"
                        ));
                    }
                    _ => {}
                }
            }
            Item::Block { close: None, .. } | Item::Comment => {}
        }
    }

    let mut doc = Doc::default();
    doc.int("version", 1).str("protocol", "openvpn");
    let nets = |v: &[IpNet]| v.iter().map(ToString::to_string).collect::<Vec<_>>();
    if net.nopull || !net.routes.is_empty() {
        doc.list("routes", &nets(&net.routes));
    }
    if !net.exclude.is_empty() {
        doc.list("exclude", &nets(&net.exclude));
    }
    if net.nopull || !net.dns_servers.is_empty() {
        let ips: Vec<String> = net.dns_servers.iter().map(ToString::to_string).collect();
        doc.list("dns_servers", &ips);
    }
    if !net.dns_domains.is_empty() {
        doc.list("dns_domains", &net.dns_domains);
    }
    if net.nopull {
        d.notes.push(
            "`route-nopull`: `routes` and `dns_servers` hold only this file's lines; DNS domains the server pushes still merge with `dns_domains`"
                .into(),
        );
    } else {
        if net.routed {
            d.notes.push(
                "warning: `routes` replaces the routes the server pushes (openvpn adds `route` lines to them); add any pushed network you need to `routes`"
                    .into(),
            );
        }
        if !net.dns_servers.is_empty() {
            d.notes.push(
                "warning: `dns_servers` replaces the DNS servers the server pushes (openvpn adds `dhcp-option DNS` to them); add any pushed server you need to `dns_servers`"
                    .into(),
            );
        }
    }
    let mut config = Vec::new();
    for (i, line) in lines.into_iter().enumerate() {
        if let Some(line) = line {
            config.push(line);
            d.config_lines.push(i + 1);
        }
    }
    let table = doc.table("openvpn");
    // A cert or key moved to the keychain: the Daemon prompts for both.
    if d.offers
        .iter()
        .any(|o| matches!(o.field, Field::Cert | Field::Key | Field::Pkcs12))
    {
        table.bool("client_cert", true);
    }
    table.text("config", &config.join("\n"));
    d.toml = Some(doc.finish());
    d
}

fn drop_lines(lines: &mut [Option<String>], first: usize, last: usize) {
    for l in &mut lines[first - 1..last] {
        *l = None;
    }
}

fn push(v: &mut Vec<IpNet>, net: IpNet) {
    if !v.contains(&net) {
        v.push(net);
    }
}

/// `# OVPN_ACCESS_SERVER_USERNAME=alice` → `alice`.
fn marker_value(text: &str, marker: &str) -> Option<String> {
    let at = text.to_ascii_uppercase().find(marker)?;
    let rest = text[at + marker.len()..].trim_start();
    let value = rest.strip_prefix('=')?.trim();
    (!value.is_empty()).then(|| value.to_owned())
}

/// `route network [netmask] [gateway] [metric]`.
fn route(args: &[String]) -> Result<Route, String> {
    let Some(target) = args.first() else {
        return Err("`route` names no network".into());
    };
    let via_net = args.get(2).is_some_and(|g| g == "net_gateway");
    if target == "remote_host" {
        return if via_net {
            Ok(Route::GatewayPin)
        } else {
            Err("`route remote_host` only makes sense via `net_gateway`".into())
        };
    }
    let addr: Ipv4Addr = target.parse().map_err(|_| {
        format!("`route`: `{target}` is not an IPv4 network; Profile routes are CIDRs, add one to `routes` by hand")
    })?;
    let prefix = match args.get(1).map(String::as_str) {
        None | Some("default") => 32,
        Some(m) => m
            .parse()
            .ok()
            .and_then(mask_prefix)
            .ok_or_else(|| format!("`route`: `{m}` is not a netmask"))?,
    };
    let net = IpNet::V4(Ipv4Net::new(addr, prefix).expect("prefix ≤ 32").trunc());
    Ok(if via_net {
        Route::Exclude(net)
    } else {
        Route::Include(net)
    })
}

/// `route-ipv6 network/bits [gateway] [metric]`.
fn route6(args: &[String]) -> Result<Route, String> {
    let Some(target) = args.first() else {
        return Err("`route-ipv6` names no network".into());
    };
    let net = target
        .parse::<Ipv6Net>()
        .or_else(|_| target.parse::<Ipv6Addr>().map(Ipv6Net::from))
        .map_err(|_| format!("`route-ipv6`: `{target}` is not an IPv6 network"))?;
    let net = IpNet::V6(net.trunc());
    Ok(if args.get(1).is_some_and(|g| g == "net_gateway") {
        Route::Exclude(net)
    } else {
        Route::Include(net)
    })
}
