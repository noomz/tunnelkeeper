//! `[openvpn]`: the `.ovpn` body, filtered against the directive allowlist
//! (§C.profile T15). Every refused line is listed; nothing is dropped.

use toml::Table;

use crate::host::check_host;
use crate::profile::{Openvpn, Remote};
use crate::walk::{Errors, Fields, join};

const PATH: &str = "openvpn";

const BLOCKS: &[&str] = &["ca", "tls-auth", "tls-crypt", "extra-certs", "crl-verify"];
const PROTOS: &[&str] = &[
    "udp",
    "udp4",
    "udp6",
    "tcp",
    "tcp4",
    "tcp6",
    "tcp-client",
    "tcp4-client",
    "tcp6-client",
];
const U32: i64 = u32::MAX as i64;
/// openvpn reads config lines into a 256-byte buffer and splits longer
/// ones; the tail would be parsed as a new line we never checked.
const MAX_LINE: usize = 255;

pub(crate) fn read(t: &Table, errs: &mut Errors) -> Option<Openvpn> {
    let mut f = Fields::new(PATH, t);
    let config = f.required_str("config", errs);
    let client_cert = f.bool("client_cert", errs).unwrap_or(false);
    f.finish(errs);
    let config = config?;
    let remotes = check_config(&join(PATH, "config"), config, errs);
    Some(Openvpn {
        config: config.to_owned(),
        remotes,
        client_cert,
    })
}

/// One item of a `.ovpn` body, read exactly as openvpn reads it. The
/// validator and the importer both walk these, so they never disagree on
/// what a line is (B4).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Item {
    /// An empty line or a `#`/`;` comment.
    Comment,
    /// A line naming an Access Server user marker (V15).
    UserMarker(&'static str),
    /// A directive, `--` prefix removed, quotes resolved.
    Directive { name: String, args: Vec<String> },
    /// An inline block from its open line to `close` (None: never closed).
    /// `body` holds the trimmed lines between, each ending in `\n`.
    Block {
        name: String,
        body: String,
        close: Option<usize>,
    },
    /// A line openvpn would read differently from us, or not at all.
    Bad(String),
}

/// An [`Item`] with its 1-based line number and trimmed line text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry<'a> {
    pub line: usize,
    pub text: &'a str,
    pub item: Item,
}

/// Access Server writes the user into comments; a Profile holds no
/// username (V15).
pub const USER_MARKERS: &[&str] = &["OVPN_ACCESS_SERVER_USERNAME", "OVPN_ACCESS_SERVER_PROFILE"];

/// Reads a `.ovpn` body into items. Errors inside a block come before
/// the block itself.
pub fn entries(config: &str) -> Vec<Entry<'_>> {
    let mut out = Vec::new();
    let mut open: Option<(usize, &str, String, String)> = None;
    for (i, raw) in config.lines().enumerate() {
        let line = i + 1;
        let bad = |text, m: String| Entry {
            line,
            text,
            item: Item::Bad(m),
        };
        // Read lines exactly as openvpn will: ASCII only (so trimming agrees
        // with C isspace), no line openvpn would split.
        if raw.len() > MAX_LINE {
            out.push(bad(
                raw,
                format!("line longer than {MAX_LINE} bytes; openvpn would split it"),
            ));
            continue;
        }
        if let Some(c) = raw.chars().find(|c| c.is_control() && *c != '\t') {
            out.push(bad(raw, format!("control character {c:?}")));
            continue;
        }
        if let Some(c) = raw.chars().find(|c| !c.is_ascii()) {
            out.push(bad(
                raw,
                format!("non-ASCII character {c:?}; the config is ASCII text"),
            ));
            continue;
        }
        let text = raw.trim_ascii();
        if let Some((first, open_text, name, mut body)) = open.take() {
            // openvpn ends a block at a line that starts with the close tag
            // and drops the rest of it: text there would hide what follows.
            let close = format!("</{name}>");
            if let Some(rest) = text.strip_prefix(close.as_str()) {
                if !rest.is_empty() {
                    out.push(bad(text, format!("text after `{close}`")));
                }
                out.push(Entry {
                    line: first,
                    text: open_text,
                    item: Item::Block {
                        name,
                        body,
                        close: Some(line),
                    },
                });
            } else if text.contains('<') {
                out.push(bad(text, format!("`<` inside `<{name}>`")));
                open = Some((first, open_text, name, body));
            } else {
                body.push_str(text);
                body.push('\n');
                open = Some((first, open_text, name, body));
            }
            continue;
        }
        let upper = text.to_ascii_uppercase();
        let item = if let Some(marker) = USER_MARKERS.iter().find(|m| upper.contains(*m)) {
            Item::UserMarker(marker)
        } else if text.is_empty() || text.starts_with(['#', ';']) {
            Item::Comment
        } else if let Some(name) = text.strip_prefix('<').and_then(|r| r.strip_suffix('>')) {
            if let Some(stray) = name.strip_prefix('/') {
                Item::Bad(format!("`</{stray}>` closes no block"))
            } else {
                open = Some((line, text, name.to_owned(), String::new()));
                continue;
            }
        } else {
            match tokens(text) {
                Err(m) => Item::Bad(m),
                Ok(words) => match words.split_first() {
                    None => Item::Comment,
                    Some((name, args)) => Item::Directive {
                        name: name.strip_prefix("--").unwrap_or(name).to_owned(),
                        args: args.to_vec(),
                    },
                },
            }
        };
        out.push(Entry { line, text, item });
    }
    if let Some((line, text, name, body)) = open {
        out.push(Entry {
            line,
            text,
            item: Item::Block {
                name,
                body,
                close: None,
            },
        });
    }
    out
}

/// Checks every line; returns the `remote` lines.
pub(crate) fn check_config(path: &str, config: &str, errs: &mut Errors) -> Vec<Remote> {
    let mut remotes = Vec::new();
    let mut saw_remote = false;
    for e in entries(config) {
        let at = format!("{path}:{}", e.line);
        match e.item {
            Item::Comment => {}
            Item::UserMarker(marker) => errs.add(
                at,
                format!("`{marker}` names a user; a Profile holds no username"),
            ),
            Item::Bad(m) => errs.add(at, m),
            Item::Block { name, body, close } => {
                if !BLOCKS.contains(&name.as_str()) {
                    errs.add(at.clone(), block_refusal(&name));
                } else if close.is_some()
                    && let Err(m) = check_block(&name, &body)
                {
                    errs.add(at.clone(), m);
                }
                if close.is_none() {
                    errs.add(at, format!("`<{name}>` is never closed"));
                }
            }
            Item::Directive { name, args } => {
                saw_remote |= name == "remote";
                match directive(&name, &args) {
                    Ok(Some(remote)) => remotes.push(remote),
                    Ok(None) => {}
                    Err(m) => errs.add(at, m),
                }
            }
        }
    }
    if !saw_remote {
        errs.add(path, "no `remote` line: name at least one server");
    }
    remotes
}

/// openvpn's line grammar: whitespace-separated words, "double" quotes
/// with backslash escapes, 'single' quotes, `#`/`;` comment at a word start.
fn tokens(line: &str) -> Result<Vec<String>, String> {
    let mut out = Vec::new();
    let mut word = String::new();
    let mut in_word = false;
    let mut chars = line.chars();
    while let Some(c) = chars.next() {
        match c {
            c if c.is_whitespace() => {
                if in_word {
                    out.push(std::mem::take(&mut word));
                    in_word = false;
                }
            }
            '#' | ';' if !in_word => break,
            '"' => {
                in_word = true;
                loop {
                    match chars.next() {
                        Some('"') => break,
                        Some('\\') => word.push(chars.next().ok_or("unterminated quote")?),
                        Some(c) => word.push(c),
                        None => return Err("unterminated quote".into()),
                    }
                }
            }
            '\'' => {
                in_word = true;
                loop {
                    match chars.next() {
                        Some('\'') => break,
                        Some(c) => word.push(c),
                        None => return Err("unterminated quote".into()),
                    }
                }
            }
            '\\' => {
                in_word = true;
                word.push(chars.next().ok_or("trailing backslash")?);
            }
            c => {
                in_word = true;
                word.push(c);
            }
        }
    }
    if in_word {
        out.push(word);
    }
    Ok(out)
}

fn directive(name: &str, args: &[String]) -> Result<Option<Remote>, String> {
    if let Some(why) = refusal(name) {
        return Err(format!("`{name}` refused: {why}"));
    }
    if name == "auth-user-pass" && !args.is_empty() {
        return Err(
            "`auth-user-pass` takes no file: usernames and passwords come from the keychain or a prompt"
                .into(),
        );
    }
    if name == "setenv" && args.first().is_some_and(|a| a.eq_ignore_ascii_case("opt")) {
        return Err(
            "`setenv opt` refused: it makes the next directive optional yet still applied".into(),
        );
    }
    if let Some(arg) = args.iter().find(|a| a.contains('/')) {
        return Err(format!(
            "`{name}`: argument `{arg}` looks like a file path; a Profile names no paths"
        ));
    }
    let arg = |i: usize| args[i].as_str();
    match name {
        "client"
        | "tls-client"
        | "pull"
        | "nobind"
        | "float"
        | "persist-key"
        | "persist-tun"
        | "remote-random"
        | "auth-nocache"
        | "push-peer-info"
        | "mute-replay-warnings" => count(name, args, 0, 0),
        "auth-user-pass" => Ok(()),
        "dev" | "dev-type" => {
            count(name, args, 1, 1)?;
            one_of(name, arg(0), &["tun"])
        }
        "proto" => {
            count(name, args, 1, 1)?;
            one_of(name, arg(0), PROTOS)
        }
        "remote" => {
            count(name, args, 1, 3)?;
            check_host(arg(0)).map_err(|m| format!("`remote`: {m}"))?;
            let port = match args.get(1) {
                Some(p) => Some(port(name, p)?),
                None => None,
            };
            if let Some(proto) = args.get(2) {
                one_of(name, proto, PROTOS)?;
            }
            return Ok(Some(Remote {
                host: arg(0).to_owned(),
                port,
                proto: args.get(2).cloned(),
            }));
        }
        "port" | "rport" => {
            count(name, args, 1, 1)?;
            port(name, arg(0)).map(drop)
        }
        "resolv-retry" => {
            count(name, args, 1, 1)?;
            if arg(0) == "infinite" {
                Ok(())
            } else {
                int(name, arg(0), 0, U32)
            }
        }
        "server-poll-timeout" | "connect-timeout" => {
            count(name, args, 1, 1)?;
            int(name, arg(0), 0, 86_400)
        }
        "explicit-exit-notify" => {
            count(name, args, 0, 1)?;
            args.iter().try_for_each(|a| int(name, a, 0, 100))
        }
        "cipher"
        | "data-ciphers"
        | "data-ciphers-fallback"
        | "auth"
        | "tls-cipher"
        | "tls-ciphersuites"
        | "tls-groups"
        | "tls-version-max"
        | "remote-cert-eku" => count(name, args, 1, 1),
        "tls-version-min" => {
            count(name, args, 1, 2)?;
            args.get(1)
                .map_or(Ok(()), |a| one_of(name, a, &["or-highest"]))
        }
        "remote-cert-tls" => {
            count(name, args, 1, 1)?;
            one_of(name, arg(0), &["server"])
        }
        "remote-cert-ku" => count(name, args, 1, 8),
        "verify-x509-name" => {
            count(name, args, 1, 2)?;
            args.get(1).map_or(Ok(()), |a| {
                one_of(name, a, &["subject", "name", "name-prefix"])
            })
        }
        "key-direction" => {
            count(name, args, 1, 1)?;
            one_of(name, arg(0), &["0", "1"])
        }
        "reneg-sec" => {
            count(name, args, 1, 2)?;
            args.iter().try_for_each(|a| int(name, a, 0, U32))
        }
        "reneg-bytes" | "reneg-pkts" | "hand-window" | "tran-window" | "sndbuf" | "rcvbuf"
        | "ping" | "ping-restart" | "mute" => {
            count(name, args, 1, 1)?;
            int(name, arg(0), 0, U32)
        }
        "keepalive" => {
            count(name, args, 2, 2)?;
            args.iter().try_for_each(|a| int(name, a, 0, U32))
        }
        "tun-mtu" => {
            count(name, args, 1, 1)?;
            int(name, arg(0), 68, 65_535)
        }
        "mssfix" => {
            count(name, args, 0, 2)?;
            if let Some(a) = args.first() {
                int(name, a, 0, 65_535)?;
            }
            args.get(1)
                .map_or(Ok(()), |a| one_of(name, a, &["mtu", "fixed"]))
        }
        "fragment" => {
            count(name, args, 1, 2)?;
            int(name, arg(0), 0, 65_535)?;
            args.get(1).map_or(Ok(()), |a| one_of(name, a, &["mtu"]))
        }
        "comp-lzo" => {
            count(name, args, 0, 1)?;
            args.first()
                .map_or(Ok(()), |a| one_of(name, a, &["yes", "no", "adaptive"]))
        }
        "compress" => {
            count(name, args, 0, 1)?;
            args.first().map_or(Ok(()), |a| {
                one_of(
                    name,
                    a,
                    &["lzo", "lz4", "lz4-v2", "stub", "stub-v2", "migrate"],
                )
            })
        }
        "allow-compression" => {
            count(name, args, 1, 1)?;
            one_of(name, arg(0), &["yes", "no", "asym"])
        }
        "setenv" => count(name, args, 1, 2),
        "verb" => {
            count(name, args, 1, 1)?;
            int(name, arg(0), 0, 11)
        }
        _ => Err(format!("`{name}` refused: not in the directive allowlist")),
    }
    .map(|()| None)
}

/// Directives refused with a reason more useful than "not allowlisted".
fn refusal(name: &str) -> Option<&'static str> {
    Some(match name {
        "up"
        | "down"
        | "down-pre"
        | "up-restart"
        | "route-up"
        | "route-pre-down"
        | "ipchange"
        | "tls-verify"
        | "auth-user-pass-verify"
        | "client-connect"
        | "client-disconnect"
        | "learn-address"
        | "tls-export-cert"
        | "iproute"
        | "dns-updown" => "runs a program as root",
        "plugin" => "loads code as root",
        "script-security" => "scripts are never allowed",
        "ca" | "tls-auth" | "tls-crypt" | "extra-certs" | "crl-verify" => {
            "file form; put the content in an inline block instead"
        }
        "cert"
        | "key"
        | "pkcs12"
        | "cryptoapicert"
        | "management-external-key"
        | "management-external-cert" => "the client certificate and key are keychain secrets",
        n if n.starts_with("pkcs11-") => "the client certificate and key are keychain secrets",
        "tls-crypt-v2" => "per-client key, refused in v1",
        "route" | "route-ipv6" | "redirect-gateway" | "redirect-private" | "route-nopull"
        | "route-gateway" | "route-metric" | "route-delay" | "route-noexec" | "block-ipv6" => {
            "routes come from the Profile's `routes` and `exclude`"
        }
        "dhcp-option" | "dns" | "block-outside-dns" => {
            "DNS comes from the Profile's `dns_servers` and `dns_domains`"
        }
        n if n.starts_with("management") => "the Daemon owns the management socket",
        n if n.starts_with("ifconfig") || n.starts_with("connect-retry") => "set by the Daemon",
        "user" | "group" | "dev-node" | "auth-retry" | "pull-filter" | "daemon"
        | "ifconfig-noexec" => "set by the Daemon",
        "config" | "cd" | "chroot" | "log" | "log-append" | "status" | "writepid" | "askpass"
        | "secret" => "names a file or changes the process",
        n if n.starts_with("http-proxy") || n.starts_with("socks-proxy") => {
            "proxies are not supported in v1"
        }
        "ignore-unknown-option" => "it would let openvpn skip unknown directives",
        _ => return None,
    })
}

fn block_refusal(name: &str) -> String {
    let why = match name {
        "cert" | "key" | "pkcs12" => "the client certificate and key are keychain secrets",
        "auth-user-pass" | "http-proxy-user-pass" => "credentials live in the user's keychain",
        "tls-crypt-v2" => "per-client key, refused in v1",
        "connection" => "<connection> blocks are not supported in v1",
        _ => "not in the inline block allowlist",
    };
    format!("`<{name}>` refused: {why}")
}

fn check_block(name: &str, body: &str) -> Result<(), String> {
    let marker = match name {
        "ca" | "extra-certs" => "-----BEGIN CERTIFICATE-----",
        "crl-verify" => "-----BEGIN X509 CRL-----",
        "tls-auth" | "tls-crypt" => "-----BEGIN OpenVPN Static key V1-----",
        _ => return Ok(()),
    };
    if body.contains(marker) {
        Ok(())
    } else {
        Err(format!("`<{name}>` holds no `{marker}`"))
    }
}

fn count(name: &str, args: &[String], min: usize, max: usize) -> Result<(), String> {
    if (min..=max).contains(&args.len()) {
        Ok(())
    } else if min == max {
        Err(format!(
            "`{name}` takes {min} argument(s), found {}",
            args.len()
        ))
    } else {
        Err(format!(
            "`{name}` takes {min} to {max} arguments, found {}",
            args.len()
        ))
    }
}

fn one_of(name: &str, arg: &str, allowed: &[&str]) -> Result<(), String> {
    if allowed.contains(&arg) {
        Ok(())
    } else {
        Err(format!(
            "`{name}`: `{arg}` not allowed; expected one of {}",
            allowed.join(", ")
        ))
    }
}

fn int(name: &str, arg: &str, min: i64, max: i64) -> Result<(), String> {
    match arg.parse::<i64>() {
        Ok(n) if (min..=max).contains(&n) => Ok(()),
        _ => Err(format!(
            "`{name}`: `{arg}` must be an integer from {min} to {max}"
        )),
    }
}

fn port(name: &str, arg: &str) -> Result<u16, String> {
    match arg.parse::<u16>() {
        Ok(p) if p > 0 => Ok(p),
        _ => Err(format!("`{name}`: port `{arg}` must be 1 to 65535")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tokenizer() {
        let t = |s: &str| tokens(s).unwrap();
        assert_eq!(
            t("remote vpn.example.com 1194 udp"),
            ["remote", "vpn.example.com", "1194", "udp"]
        );
        assert_eq!(
            t(r#"verify-x509-name "CN=vpn, O=Ex \"A\"" subject"#),
            ["verify-x509-name", r#"CN=vpn, O=Ex "A""#, "subject"]
        );
        assert_eq!(t("setenv 'A B' x # comment"), ["setenv", "A B", "x"]);
        assert_eq!(t("verb 3 ;comment"), ["verb", "3"]);
        assert_eq!(t("a#b"), ["a#b"]);
        assert!(tokens("setenv \"open").is_err());
        assert!(tokens("verb \\").is_err());
    }

    #[test]
    fn dash_prefix_and_quotes_do_not_dodge_the_allowlist() {
        for line in ["--up x", "\"up\" x", "'plugin' x", "--script-security 2"] {
            let mut errs = Errors::default();
            check_config("c", &format!("remote h\n{line}"), &mut errs);
            assert_eq!(errs.0.len(), 1, "{line}: {:?}", errs.0);
            assert!(errs.0[0].msg.contains("refused"), "{line}");
        }
    }
}
