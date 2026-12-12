//! Settings window (T60, §C.gui): the user's switches, and what the Profiles section shows.
//! Pure, L0; \`windows\` and \`agent\` do the I/O.

use std::path::Path;

use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

use tunnelkeeper_api::Mirror;
use tunnelkeeper_api::wire::{Protocol, TunnelId, TunnelState};
use tunnelkeeper_import::{Field, Imported};
use tunnelkeeper_keychain::Listed;
use tunnelkeeper_profile::{Fragmentation, Ike, IkeMode, Ipv6Leak, Profile, Settings};
use zeroize::Zeroizing;

use crate::model::{Dot, Note, dot, state_text};

/// In the app data dir.
pub const FILE: &str = "settings.json";

/// The General switches. Missing keys read as on.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Prefs {
    /// The status window at this GUI's Connect click (T55).
    pub progress_window: bool,
    pub notify_connecting: bool,
    pub notify_connected: bool,
    /// Could not connect, dropped, reconnecting.
    pub notify_problems: bool,
    /// Linux: tell when a newer release is out (T61; checks GitHub at most once a day).
    pub new_version: bool,
}

impl Default for Prefs {
    fn default() -> Self {
        Self {
            progress_window: true,
            notify_connecting: true,
            notify_connected: true,
            notify_problems: true,
            new_version: true,
        }
    }
}

impl Prefs {
    /// A missing or unreadable file = defaults.
    pub fn load(dir: &Path) -> Self {
        std::fs::read(dir.join(FILE))
            .ok()
            .and_then(|b| serde_json::from_slice(&b).ok())
            .unwrap_or_default()
    }

    /// Whole file: temp + rename.
    pub fn save(&self, dir: &Path) -> Result<(), String> {
        std::fs::create_dir_all(dir).map_err(|e| e.to_string())?;
        let tmp = dir.join(format!("{FILE}.tmp"));
        let body = serde_json::to_vec_pretty(self).map_err(|e| e.to_string())?;
        std::fs::write(&tmp, body).map_err(|e| e.to_string())?;
        std::fs::rename(&tmp, dir.join(FILE)).map_err(|e| e.to_string())
    }

    /// False: no such switch.
    pub fn set(&mut self, key: &str, on: bool) -> bool {
        let slot = match key {
            "progress_window" => &mut self.progress_window,
            "notify_connecting" => &mut self.notify_connecting,
            "notify_connected" => &mut self.notify_connected,
            "notify_problems" => &mut self.notify_problems,
            "new_version" => &mut self.new_version,
            _ => return false,
        };
        *slot = on;
        true
    }

    /// Whether a notification is posted. V44: prompts, refusals and results always are, and so
    /// is \`own_failure\`: a failure of this GUI's own Connect click no open window shows.
    pub fn shows(&self, n: &Note, own_failure: bool) -> bool {
        match n {
            Note::Connecting(_) => self.notify_connecting,
            Note::Up(_) => self.notify_connected,
            Note::Failed(..) => self.notify_problems || own_failure,
            Note::Dropped(_) | Note::Reconnecting(_) => self.notify_problems,
            Note::Prompt(..) | Note::Refused(..) | Note::Done(..) | Note::Release(..) => true,
        }
    }
}

// ---- the Profiles list ----

/// One row of the Profiles list, with what the details header shows.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ListRow {
    pub name: String,
    pub protocol: &'static str,
    pub valid: bool,
    /// Page class of the state dot.
    pub dot: &'static str,
    /// Menu words (T55); empty when off.
    pub state: String,
    /// Connect / Disconnect / none (in between: the status window has the actions).
    pub action: Option<&'static str>,
}

fn wire_protocol(p: Protocol) -> &'static str {
    match p {
        Protocol::Ipsec => "IPsec",
        Protocol::Openvpn => "OpenVPN",
        Protocol::Globalprotect => "GlobalProtect",
        Protocol::FortiSsl => "Forti SSL-VPN",
    }
}

fn dot_class(d: Dot) -> &'static str {
    match d {
        Dot::Off => "off",
        Dot::Busy => "busy",
        Dot::Up => "up",
        Dot::Failed => "failed",
        Dot::Input => "input",
    }
}

/// Every Profile in the store, by name.
pub fn profiles(m: &Mirror, answered: &BTreeSet<TunnelId>) -> Vec<ListRow> {
    let mut v: Vec<ListRow> = m
        .profiles()
        .iter()
        .map(|p| {
            let t = m.tunnels().find(|t| t.profile == p.name);
            let (dot, state, action) = match t {
                None => (
                    "off",
                    if p.valid {
                        String::new()
                    } else {
                        "Invalid Profile".into()
                    },
                    p.valid.then_some("connect"),
                ),
                Some(t) => (
                    dot_class(dot(t.state)),
                    state_text(t, answered.contains(&t.id)),
                    match t.state {
                        TunnelState::Up | TunnelState::Reauth => Some("disconnect"),
                        TunnelState::Failed => p.valid.then_some("connect"),
                        _ => None,
                    },
                ),
            };
            ListRow {
                name: p.name.clone(),
                protocol: p.protocol.map_or("", wire_protocol),
                valid: p.valid,
                dot,
                state,
                action,
            }
        })
        .collect();
    v.sort_by(|a, b| a.name.cmp(&b.name));
    v
}

// ---- Profile details (§C.gui Profile details) ----

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Group {
    pub title: &'static str,
    pub rows: Vec<Line>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Line {
    pub label: &'static str,
    /// Several values: one per line.
    pub value: String,
}

fn line(label: &'static str, value: impl Into<String>) -> Line {
    Line {
        label,
        value: value.into(),
    }
}

fn dflt(v: impl std::fmt::Display, set: bool) -> String {
    if set {
        v.to_string()
    } else {
        format!("{v} (default)")
    }
}

/// "8 h", "30 min", "45 s".
fn span(s: u32) -> String {
    if s.is_multiple_of(3600) {
        format!("{} h", s / 3600)
    } else if s.is_multiple_of(60) {
        format!("{} min", s / 60)
    } else {
        format!("{s} s")
    }
}

fn dh_group(t: &str) -> Option<u8> {
    Some(match t {
        "modp1024" => 2,
        "modp1536" => 5,
        "modp2048" => 14,
        "modp3072" => 15,
        "modp4096" => 16,
        "modp6144" => 17,
        "modp8192" => 18,
        "ecp256" => 19,
        "ecp384" => 20,
        "ecp521" => 21,
        "curve25519" | "x25519" => 31,
        "curve448" | "x448" => 32,
        _ => return None,
    })
}

/// One strongSwan proposal in words: "AES-256 · SHA-256 · DH group 14". \`esp\`: DH is PFS.
pub fn proposal(p: &str, esp: bool) -> String {
    p.split('-')
        .map(|t| {
            if let Some(g) = dh_group(t) {
                return format!("{} group {g}", if esp { "PFS" } else { "DH" });
            }
            if let Some(bits) = t.strip_prefix("aes") {
                return match bits.strip_suffix("gcm16") {
                    Some(b) => format!("AES-{b}-GCM"),
                    None => format!("AES-{bits}"),
                };
            }
            if let Some(h) = t.strip_prefix("prfsha") {
                return format!("PRF SHA-{h}");
            }
            if let Some(h) = t.strip_prefix("sha") {
                return format!("SHA-{h}");
            }
            match t {
                "chacha20poly1305" => "ChaCha20-Poly1305".into(),
                "esn" => "ESN".into(),
                "noesn" => "no ESN".into(),
                t => t.into(),
            }
        })
        .collect::<Vec<_>>()
        .join(" · ")
}

fn list<T: std::fmt::Display>(v: &[T]) -> String {
    v.iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join("\n")
}

/// The protocol as the list shows it.
pub fn protocol_name(p: &Profile) -> &'static str {
    match p.settings {
        Settings::Ipsec(_) => "IPsec",
        Settings::Openvpn(_) => "OpenVPN",
        Settings::Globalprotect(_) => "GlobalProtect",
        Settings::FortiSsl(_) => "Forti SSL-VPN",
    }
}

fn pin(sha: Option<&String>) -> String {
    match sha {
        Some(s) => format!("pinned (SHA-256 {}…)", &s[..s.len().min(12)]),
        None => "checked against the system's trusted certificates".into(),
    }
}

fn cert(on: bool) -> &'static str {
    if on {
        "asked for at connect"
    } else {
        "not used"
    }
}

/// Read-only details in plain words; defaults marked as such (§C.profile T57).
pub fn details(p: &Profile) -> Vec<Group> {
    let gateway = match &p.settings {
        Settings::Ipsec(s) => s.gateway.clone(),
        Settings::Openvpn(s) => list(&s.remotes.iter().map(|r| r.host.clone()).collect::<Vec<_>>()),
        Settings::Globalprotect(s) => s.portal.clone(),
        Settings::FortiSsl(s) => s.gateway.clone(),
    };
    let mut common = vec![
        line("Protocol", protocol_name(p)),
        line("Gateway", gateway),
        line(
            "Routes",
            match &p.routes {
                None => "as the Gateway sends them".into(),
                Some(r) if r.is_empty() => "none".into(),
                Some(r) => format!("{}\n(only these)", list(r)),
            },
        ),
    ];
    if !p.exclude.is_empty() {
        common.push(line("Kept outside", list(&p.exclude)));
    }
    common.push(line(
        "DNS servers",
        match &p.dns_servers {
            None => "as the Gateway sends them".into(),
            Some(d) if d.is_empty() => "none".into(),
            Some(d) => list(d),
        },
    ));
    if !p.dns_domains.is_empty() {
        common.push(line("DNS for", list(&p.dns_domains)));
    }
    common.push(line(
        "IPv6 on a full Tunnel",
        match p.ipv6_leak {
            Ipv6Leak::Block => "blocked (default)",
            Ipv6Leak::Allow => "allowed",
        },
    ));
    common.push(line(
        "Connect at login",
        if p.autoconnect { "yes" } else { "no (default)" },
    ));
    let mut groups = vec![Group {
        title: "Connection",
        rows: common,
    }];
    groups.push(match &p.settings {
        Settings::Ipsec(s) => Group {
            title: "IPsec",
            rows: vec![
                line(
                    "IKE",
                    match s.ike {
                        Ike::V1(IkeMode::Aggressive) => "version 1, aggressive mode",
                        Ike::V1(IkeMode::Main) => "version 1, main mode",
                        Ike::V2 => "version 2",
                    },
                ),
                line(
                    "Sign-in",
                    match s.ike {
                        Ike::V1(_) => "pre-shared key, then username and password (XAuth)",
                        Ike::V2 => "pre-shared key, then username and password (EAP)",
                    },
                ),
                line(
                    "Phase 1",
                    list(
                        &s.ike_proposals
                            .iter()
                            .map(|x| proposal(x, false))
                            .collect::<Vec<_>>(),
                    ),
                ),
                line(
                    "Phase 2",
                    list(
                        &s.esp_proposals
                            .iter()
                            .map(|x| proposal(x, true))
                            .collect::<Vec<_>>(),
                    ),
                ),
                line(
                    "Phase 1 lifetime",
                    s.ike_lifetime_s
                        .map_or_else(|| "4 h (strongSwan default)".into(), span),
                ),
                line(
                    "Phase 2 lifetime",
                    s.esp_lifetime_s
                        .map_or_else(|| "1 h (strongSwan default)".into(), span),
                ),
                line(
                    "Dead peer check",
                    dflt(
                        format!("every {}", span(s.dpd_s.unwrap_or(30))),
                        s.dpd_s.is_some(),
                    ),
                ),
                line(
                    "IKE fragments",
                    dflt(
                        match s.fragmentation_or_default() {
                            Fragmentation::Yes => "on",
                            Fragmentation::Accept => "accepted, never sent",
                            Fragmentation::Force => "always",
                            Fragmentation::No => "off",
                        },
                        s.fragmentation.is_some(),
                    ),
                ),
                line(
                    "Local ID",
                    s.local_id
                        .clone()
                        .unwrap_or_else(|| "this computer's address (default)".into()),
                ),
                line(
                    "Remote ID",
                    s.remote_id
                        .clone()
                        .unwrap_or_else(|| "any (default)".into()),
                ),
            ],
        },
        Settings::Openvpn(s) => Group {
            title: "OpenVPN",
            rows: vec![
                line(
                    "Servers",
                    list(
                        &s.remotes
                            .iter()
                            .map(|r| {
                                let mut t = r.host.clone();
                                if let Some(port) = r.port {
                                    t.push_str(&format!(":{port}"));
                                }
                                if let Some(proto) = &r.proto {
                                    t.push_str(&format!(" ({proto})"));
                                }
                                t
                            })
                            .collect::<Vec<_>>(),
                    ),
                ),
                line("Client certificate", cert(s.client_cert)),
            ],
        },
        Settings::Globalprotect(s) => Group {
            title: "GlobalProtect",
            rows: vec![
                line("Portal", s.portal.clone()),
                line(
                    "Gateway",
                    s.gateway
                        .clone()
                        .unwrap_or_else(|| "chosen at connect (default)".into()),
                ),
                line(
                    "HIP report",
                    if s.hip { "sent" } else { "not sent (default)" },
                ),
                line("Server key", pin(s.server_cert_sha256.as_ref())),
                line("Client certificate", cert(s.client_cert)),
            ],
        },
        Settings::FortiSsl(s) => {
            let mut rows = vec![line("Gateway", s.gateway.clone())];
            if let Some(r) = &s.realm {
                rows.push(line("Realm", r.clone()));
            }
            rows.push(line(
                "Sign-in",
                if s.saml {
                    "single sign-on in a browser window (SAML)"
                } else {
                    "username and password"
                },
            ));
            rows.push(line("Server key", pin(s.server_cert_sha256.as_ref())));
            rows.push(line("Client certificate", cert(s.client_cert)));
            Group {
                title: "Forti SSL-VPN",
                rows,
            }
        }
    });
    groups
}

/// A saved keychain item as the page shows it; never its value.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SavedField {
    pub name: String,
    /// The Gateway refused it last time (V33).
    pub stale: bool,
}

pub fn saved(items: &[Listed]) -> Vec<SavedField> {
    items
        .iter()
        .map(|l| SavedField {
            name: match l.field.as_str() {
                "username" => "Username",
                "password" => "Password",
                "psk" => "Pre-shared key",
                "passphrase" => "Key passphrase",
                "cert" => "Certificate",
                "key" => "Private key",
                other => other,
            }
            .into(),
            stale: l.stale,
        })
        .collect()
}

// ---- Import… ----

/// Largest file Import… reads (FortiClient exports included).
pub const IMPORT_MAX: usize = 1024 * 1024;

/// Credentials of one imported Profile, by keychain field.
pub type Offers = Vec<(String, Zeroizing<String>)>;

/// One Profile out of a file, ready for a create-only \`profile_put\`.
pub struct Ready {
    pub name: String,
    pub toml: String,
    pub offers: Offers,
}

/// A file read by the same pipeline as \`tunnelkeeper profile import\` (T17).
pub struct Prepared {
    pub ready: Vec<Ready>,
    /// What the user reads: rejections and conversion notes.
    pub notes: Vec<String>,
}

/// \`file_name\`: its stem names a one-connection file. A PKCS#12 bundle is not opened here:
/// the certificate prompt asks at connect.
pub fn prepare(bytes: &[u8], file_name: &str) -> Result<Prepared, String> {
    if bytes.len() > IMPORT_MAX {
        return Err("This file is too large to be a VPN profile.".into());
    }
    let stem = Path::new(file_name)
        .file_stem()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| "imported".into());
    let format = tunnelkeeper_import::detect(bytes);
    let results = tunnelkeeper_import::import(bytes, format, &stem).map_err(|e| e.to_string())?;
    let mut out = Prepared {
        ready: Vec::new(),
        notes: Vec::new(),
    };
    for r in results {
        match r {
            Ok(i) => out.ready.push(ready(i, &mut out.notes)),
            Err(rej) => {
                out.notes.push(format!("{}: not imported:", rej.name));
                out.notes.extend(
                    rej.errors
                        .iter()
                        .map(|e| format!("  {}", e.to_string().replace('`', ""))),
                );
            }
        }
    }
    Ok(out)
}

fn ready(i: Imported, notes: &mut Vec<String>) -> Ready {
    let Imported {
        name,
        toml,
        offers: list,
        notes: n,
    } = i;
    // Importer notes are CLI text: no Markdown code marks in a window.
    notes.extend(
        n.into_iter()
            .map(|x| format!("{name}: {}", x.replace('`', ""))),
    );
    let mut offers = Offers::new();
    for o in list {
        let field = match o.field {
            Field::Username => "username",
            Field::Password => "password",
            Field::Cert => "cert",
            Field::Key => "key",
            Field::Pkcs12 => {
                notes.push(format!(
                    "{name}: the certificate in the file is password-protected; it is asked for at connect"
                ));
                continue;
            }
        };
        offers.push((field.to_owned(), o.value));
    }
    Ready { name, toml, offers }
}

#[cfg(test)]
mod tests;
