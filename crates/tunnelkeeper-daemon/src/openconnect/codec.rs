//! Pure parts of the openconnect adapter (§C.engine T25). Nothing here
//! spawns, reads a pipe or keeps state across sessions.

use std::borrow::Cow;
use std::ffi::OsString;
use std::net::IpAddr;
use std::path::Path;

use ipnet::{IpNet, Ipv4Net, Ipv6Net};
use tunnelkeeper_api::wire::{GpStage, PromptField, PromptKind};
use tunnelkeeper_platform::LockedBytes;
use tunnelkeeper_profile::{FortiSsl, Globalprotect};
use zeroize::Zeroizing;

use crate::charon::dns_domains;
use crate::engine::{FailureClass, PromptRequest, Pushed};
use crate::engine_hook;

/// Hook pipe write end in the tunnel process (§C.engine, B18).
pub const HOOK_FD: i32 = 3;
pub const HOOK_ENV: &str = "TUNNELKEEPER_HOOK_FD";
/// Client cert and key pipes (`-c /dev/fd/4 -k /dev/fd/5`), both processes.
pub const CERT_FD: i32 = 4;
pub const KEY_FD: i32 = 5;

/// CA bundle for a Profile without a pin. The bundled OpenSSL loads no
/// default CAs (§C.engine T21).
#[cfg(target_os = "macos")]
pub const CAFILE: &str = "/etc/ssl/cert.pem";
#[cfg(not(target_os = "macos"))]
pub const CAFILE: &str = "/etc/ssl/certs/ca-certificates.crt";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Flavor {
    Gp,
    Forti,
}

impl Flavor {
    fn protocol(self) -> &'static str {
        match self {
            Flavor::Gp => "--protocol=gp",
            Flavor::Forti => "--protocol=fortinet",
        }
    }
}

/// What one openconnect Profile connects to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Target {
    pub flavor: Flavor,
    /// Portal (GP) or gateway (Forti) URL the login starts at.
    pub url: String,
    /// `host[:port]` of that URL.
    pub authority: String,
    /// Profile `server_cert_sha256`: 64 hex digits, SPKI SHA-256 (V36).
    pub pin: Option<String>,
    /// GP gateway pin (host or host:port).
    pub gateway: Option<String>,
    pub hip: bool,
    pub client_cert: bool,
    /// Forti `saml = true`.
    pub saml: bool,
}

/// `host[:port]` of a Profile server value (`host`, `host:port` or an https URL).
fn authority(server: &str) -> &str {
    let rest = server.strip_prefix("https://").unwrap_or(server);
    let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    &rest[..end]
}

fn https(server: &str) -> String {
    if server.starts_with("https://") {
        server.to_owned()
    } else {
        format!("https://{server}")
    }
}

impl Target {
    pub fn globalprotect(gp: &Globalprotect) -> Self {
        Self {
            flavor: Flavor::Gp,
            url: https(&gp.portal),
            authority: authority(&gp.portal).to_owned(),
            pin: gp.server_cert_sha256.clone(),
            gateway: gp.gateway.clone(),
            hip: gp.hip,
            client_cert: gp.client_cert,
            saml: false,
        }
    }

    pub fn forti_ssl(f: &FortiSsl) -> Self {
        let auth = authority(&f.gateway).to_owned();
        let url = match &f.realm {
            Some(realm) => format!("https://{auth}/remote/login?realm={realm}"),
            None => https(&f.gateway),
        };
        Self {
            flavor: Flavor::Forti,
            url,
            authority: auth,
            pin: f.server_cert_sha256.clone(),
            gateway: None,
            hip: false,
            client_cert: f.client_cert,
            saml: f.saml,
        }
    }

    /// GP SAML at the gateway stage: log in again at the chosen gateway
    /// (`--usergroup gateway:` treats the URL as a gateway, B20).
    pub fn gateway_stage(&self, name: &str) -> Self {
        Self {
            url: https(name),
            authority: authority(name).to_owned(),
            ..self.clone()
        }
    }

    /// `https://<authority>`: the SAML prompt's `saml_server` (§C.api T32).
    pub fn origin(&self) -> String {
        format!("https://{}", self.authority)
    }

    /// Forti SAML start page the Client opens (§C.engine T25).
    pub fn forti_saml_url(&self, realm: Option<&str>) -> String {
        match realm {
            Some(r) => format!("https://{}/remote/saml/start?realm={r}", self.authority),
            None => format!("https://{}/remote/saml/start", self.authority),
        }
    }
}

/// Why an argv could not be built. The adapter fails the Tunnel
/// `Unclassified`: nothing a retry would fix.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ArgError {
    /// Own exe path unusable inside `--script '<exe>' engine-hook`
    /// (`/bin/sh -c` quoting) or not UTF-8.
    ExePath,
    /// Login output value not safe for argv.
    Value(&'static str),
}

fn os(s: impl Into<String>) -> OsString {
    OsString::from(s.into())
}

fn cert_args(a: &mut Vec<OsString>) {
    a.push(os("-c"));
    a.push(os(format!("/dev/fd/{CERT_FD}")));
    a.push(os("-k"));
    a.push(os(format!("/dev/fd/{KEY_FD}")));
}

/// Login: `openconnect --authenticate`, spawned as nobody. stdin line 1 =
/// password (SAML: cookie value). Pin → `--servercert sha256:<hex>` and no
/// `--cafile` (a CA-valid chain skips the pin check); no pin → `--cafile`
/// (V36, B17). `usergroup`: GP SAML `portal:<cookie name>`.
pub fn login_args(t: &Target, cafile: &Path, usergroup: Option<&str>) -> Vec<OsString> {
    let mut a = vec![
        os("--authenticate"),
        os(t.flavor.protocol()),
        os("--non-inter"),
        os("--passwd-on-stdin"),
    ];
    match &t.pin {
        Some(hex) => {
            a.push(os("--servercert"));
            a.push(os(format!("sha256:{}", hex.to_ascii_lowercase())));
        }
        None => {
            a.push(os("--cafile"));
            a.push(cafile.as_os_str().to_owned());
        }
    }
    if let Some(g) = usergroup {
        a.push(os("--usergroup"));
        a.push(os(g));
    }
    if t.client_cert {
        cert_args(&mut a);
    }
    // openconnect applies --usergroup only to a URL without path (main.c:2388, B21).
    a.push(os(match usergroup {
        Some(_) => https(&t.authority),
        None => t.url.clone(),
    }));
    a
}

/// What the tunnel step needs beyond the Target.
#[derive(Debug, Clone)]
pub struct TunnelOpts<'a> {
    pub tun: &'a str,
    /// `-U` user (nobody).
    pub user: &'a str,
    /// Own executable: `engine-hook` script and HIP csd-wrapper.
    pub exe: &'a Path,
    /// ≥ the Daemon's reconnect budget (§C.arch T25).
    pub reconnect_timeout_s: u64,
}

/// Tunnel: `--cookie-on-stdin`, pinned to the cert seen at login, no
/// `--cafile`, `--script` = own `engine-hook` (V2). No secret in argv.
pub fn tunnel_args(
    t: &Target,
    login: &Login,
    o: &TunnelOpts<'_>,
) -> Result<Vec<OsString>, ArgError> {
    let exe = o.exe.to_str().ok_or(ArgError::ExePath)?;
    if exe.contains('\'') || exe.chars().any(char::is_control) || !exe.starts_with('/') {
        return Err(ArgError::ExePath);
    }
    let mut a = vec![
        os(t.flavor.protocol()),
        os("--non-inter"),
        os("--cookie-on-stdin"),
    ];
    match &login.trust {
        TunnelTrust::Seen(fp) => a.extend([os("--servercert"), os(fp.clone())]),
        TunnelTrust::Pin(hex) => a.extend([
            os("--servercert"),
            os(format!("sha256:{}", hex.to_ascii_lowercase())),
        ]),
        TunnelTrust::Ca(ca) => a.extend([os("--cafile"), ca.as_os_str().to_owned()]),
    }
    if let Some((host, ip)) = &login.resolve {
        a.push(os("--resolve"));
        a.push(os(format!("{host}:{ip}")));
    }
    a.extend([
        os("-i"),
        os(o.tun),
        os("-U"),
        os(o.user),
        os("--script"),
        os(format!("'{exe}' engine-hook")),
        os("--reconnect-timeout"),
        os(o.reconnect_timeout_s.to_string()),
    ]);
    if t.hip {
        a.extend([os("--csd-user"), os(o.user), os("--csd-wrapper"), os(exe)]);
    }
    if t.client_cert {
        cert_args(&mut a);
    }
    a.push(os(login.connect_url.clone()));
    Ok(a)
}

/// What the tunnel trusts (V36).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TunnelTrust {
    /// `pin-sha256:<base64>` of the Gateway key seen at login.
    Seen(String),
    /// Forti SAML (no login): the Profile pin, SPKI SHA-256 hex.
    Pin(String),
    /// Forti SAML without a pin: the OS CA bundle.
    Ca(std::path::PathBuf),
}

/// What `--authenticate` printed on success (or, Forti SAML, what the
/// Profile says). Never logged.
#[derive(Debug)]
pub struct Login {
    pub cookie: LockedBytes,
    pub host: String,
    pub connect_url: String,
    pub trust: TunnelTrust,
    /// `--resolve` pair: host as openconnect names it, the IP it used.
    pub resolve: Option<(String, IpAddr)>,
}

impl Login {
    /// Forti `saml = true`: no login process; the tunnel trusts by the
    /// login rule (B20). `cookie` = `SVPNCOOKIE=<value>`.
    pub fn forti_saml(t: &Target, cookie: &str, cafile: &Path) -> Result<Self, &'static str> {
        Ok(Self {
            cookie: LockedBytes::new(cookie.as_bytes()).map_err(|_| "COOKIE")?,
            host: t.authority.clone(),
            connect_url: https(&t.authority),
            trust: match &t.pin {
                Some(hex) => TunnelTrust::Pin(hex.clone()),
                None => TunnelTrust::Ca(cafile.to_owned()),
            },
            resolve: None,
        })
    }

    /// Address the tunnel connects to, for the Gateway host pin.
    pub fn resolved_ip(&self) -> Option<IpAddr> {
        self.resolve.as_ref().map(|(_, ip)| *ip)
    }
}

/// The single-quoted value of `KEY='…'`. openconnect prints it raw (no
/// escaping, main.c:2405), so take the text between the first quote and
/// the line's last.
fn quoted<'a>(line: &'a str, key: &str) -> Option<&'a str> {
    let rest = line.strip_prefix(key)?.strip_prefix("='")?;
    rest.strip_suffix('\'')
}

fn plain(v: &str) -> bool {
    !v.is_empty() && !v.chars().any(|c| c.is_control() || c.is_whitespace())
}

fn host_ok(h: &str) -> bool {
    !h.is_empty()
        && !h.starts_with('-')
        && h.chars()
            .all(|c| c.is_ascii_alphanumeric() || ".-:[]_".contains(c))
}

/// `pin-sha256:` + base64 of 32 bytes (44 chars, one `=`). Anything else,
/// above all the colon-less hex prefix form, re-opens B17 on the tunnel.
fn fingerprint_ok(f: &str) -> bool {
    let Some(b64) = f.strip_prefix("pin-sha256:") else {
        return false;
    };
    b64.len() == 44
        && b64.ends_with('=')
        && !b64[..43].contains('=')
        && b64[..43]
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'+' || b == b'/')
}

/// Parse `--authenticate` stdout (`COOKIE= HOST= CONNECT_URL= FINGERPRINT=
/// RESOLVE=`; empty `RESOLVE=` has no newline). Err names the bad key.
pub fn parse_login<'a>(lines: impl IntoIterator<Item = &'a str>) -> Result<Login, &'static str> {
    let mut cookie: Option<Zeroizing<String>> = None;
    let (mut host, mut url, mut fp, mut resolve) = (None, None, None, None);
    for line in lines {
        let line = line.trim_end_matches(['\n', '\r']);
        if line == "RESOLVE=" {
            continue;
        } else if line.starts_with("COOKIE=") {
            let v = quoted(line, "COOKIE").ok_or("COOKIE")?;
            if v.is_empty() || v.chars().any(char::is_control) {
                return Err("COOKIE");
            }
            cookie = Some(Zeroizing::new(v.to_owned()));
        } else if let Some(v) = quoted(line, "HOST") {
            host = Some(v);
        } else if let Some(v) = quoted(line, "CONNECT_URL") {
            url = Some(v);
        } else if let Some(v) = quoted(line, "FINGERPRINT") {
            fp = Some(v);
        } else if let Some(v) = quoted(line, "RESOLVE") {
            resolve = Some(v);
        }
    }
    let cookie = cookie.ok_or("COOKIE")?;
    let host = host.filter(|h| host_ok(h)).ok_or("HOST")?;
    let url = url
        .filter(|u| plain(u) && u.starts_with("https://"))
        .ok_or("CONNECT_URL")?;
    let fp = fp.filter(|f| fingerprint_ok(f)).ok_or("FINGERPRINT")?;
    let resolve = match resolve {
        None => None,
        Some(r) => {
            // `hostname:ip`; the hostname holds no colon, the IP may (v6).
            let (h, ip) = r.split_once(':').ok_or("RESOLVE")?;
            let ip: IpAddr = ip.parse().map_err(|_| "RESOLVE")?;
            if !host_ok(h) {
                return Err("RESOLVE");
            }
            Some((h.to_owned(), ip))
        }
    };
    let cookie = LockedBytes::new(cookie.as_bytes()).map_err(|_| "COOKIE")?;
    Ok(Login {
        cookie,
        host: host.to_owned(),
        connect_url: url.to_owned(),
        trust: TunnelTrust::Seen(fp.to_owned()),
        resolve,
    })
}

/// A value bound for an openconnect stdin line. CR, LF or NUL would spill
/// into the next prompt's line → refused (the adapter fails Unclassified).
pub fn stdin_line(value: &str) -> Option<Zeroizing<String>> {
    if value.contains(['\r', '\n', '\0']) {
        return None;
    }
    let mut s = Zeroizing::new(String::with_capacity(value.len() + 1));
    s.push_str(value);
    s.push('\n');
    Some(s)
}

/// What to do with a prompt (partial stderr line) in the login process.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PromptAction {
    /// First prompt: the login form's user field (GP label from the portal,
    /// untrusted). Write the username.
    Username,
    /// `Challenge: ` (GP) / `Code: ` (Forti): ask the person for an OTP.
    Otp,
    /// GP `GATEWAY: [..]:` select: write the chosen label.
    Gateway,
    /// Any other later prompt: the login form shown again → Auth.
    Rejected,
    /// A second gateway select (our answer matched nothing).
    Unclassified,
}

const OTP_LABELS: [&str; 2] = ["Challenge: ", "Code: "];

/// GP gateway select, as a prompt (`GATEWAY: [a|b]:`) or as the line
/// openconnect prints when it picks the only one (`GATEWAY: [a]:a`).
pub fn is_gateway_select(text: &str) -> bool {
    text.starts_with("GATEWAY: [") && text.contains("]:")
}

/// Forti's fixed line before the login form re-shown (HTTP 405,
/// fortinet.c:329), and that form's fixed user label.
const FORTI_REJECTED: &str = "Invalid credentials; try again.";
const FORTI_USER_LABEL: &str = "Username: ";

/// Prompts by order, not label: labels are untrusted and a re-shown form
/// repeats them (§C.engine T25).
#[derive(Debug)]
pub struct Prompts {
    flavor: Flavor,
    seen_user: bool,
    gateway_asked: bool,
}

impl Prompts {
    pub fn new(flavor: Flavor) -> Self {
        Self {
            flavor,
            seen_user: false,
            gateway_asked: false,
        }
    }

    /// `message`: the last full stderr line before the prompt.
    pub fn next(&mut self, label: &str, message: Option<&str>) -> PromptAction {
        if !self.seen_user {
            self.seen_user = true;
            return PromptAction::Username;
        }
        if self.flavor == Flavor::Gp && is_gateway_select(label) {
            if self.gateway_asked {
                return PromptAction::Unclassified;
            }
            self.gateway_asked = true;
            return PromptAction::Gateway;
        }
        if OTP_LABELS.contains(&label) {
            return PromptAction::Otp;
        }
        match self.flavor {
            Flavor::Gp => PromptAction::Rejected,
            // Forti says when it re-shows the login form; any other prompt
            // is an HTML-form 2FA round (HTTP 401, label from Gateway HTML, B22).
            Flavor::Forti if message == Some(FORTI_REJECTED) || label == FORTI_USER_LABEL => {
                PromptAction::Rejected
            }
            Flavor::Forti => PromptAction::Otp,
        }
    }
}

/// One INFO line of the GP gateway list: `  <label> (<name>) [priority N]`
/// or `[unprioritized]` (auth-globalprotect.c:612). Returns (label, name).
pub fn gateway_entry(line: &str) -> Option<(String, String)> {
    let rest = line.strip_prefix("  ")?;
    let rest = match rest.strip_suffix(" [unprioritized]") {
        Some(r) => r,
        None => {
            let (r, tail) = rest.rsplit_once(" [priority ")?;
            let n = tail.strip_suffix(']')?;
            if n.is_empty() || !n.bytes().all(|b| b.is_ascii_digit() || b == b'-') {
                return None;
            }
            r
        }
    };
    let (label, name) = rest.rsplit_once(" (")?;
    let name = name.strip_suffix(')')?;
    if label.is_empty() || name.is_empty() {
        return None;
    }
    Some((label.to_owned(), name.to_owned()))
}

fn same_host(name: &str, pin: &str) -> bool {
    let strip = |s: &str| -> String {
        let s = authority(s);
        s.strip_suffix(":443").unwrap_or(s).to_ascii_lowercase()
    };
    strip(name) == strip(pin)
}

/// Labels of a GP select, as openconnect offers them (sorted by priority,
/// auth-globalprotect.c:625): the partial prompt `GATEWAY: [a|b]:`. None
/// when a label holds `|` (count differs from the INFO list).
fn select_labels(prompt: &str, n: usize) -> Option<Vec<&str>> {
    let inner = prompt.strip_prefix("GATEWAY: [")?.strip_suffix("]:")?;
    let labels: Vec<&str> = inner.split('|').collect();
    (labels.len() == n).then_some(labels)
}

/// The label to answer GP's gateway select (`prompt`) with: the pin's
/// entry, else the select's first (openconnect's own default). openconnect
/// matches labels case-insensitively, first exact match wins (main.c:2664),
/// so a label shared by two entries could pick another host → None
/// (Unclassified), as a pin not listed.
pub fn choose_gateway(
    entries: &[(String, String)],
    pin: Option<&str>,
    prompt: &str,
) -> Option<String> {
    let label = match pin {
        Some(p) => entries
            .iter()
            .find(|(_, name)| same_host(name, p))?
            .0
            .as_str(),
        None if entries.len() == 1 => entries[0].0.as_str(),
        None => *select_labels(prompt, entries.len())?.first()?,
    };
    let clashes = entries
        .iter()
        .filter(|(l, _)| l.eq_ignore_ascii_case(label))
        .count();
    (clashes == 1 && !label.chars().any(char::is_control)).then(|| label.to_owned())
}

/// GP `SAML <method> authentication is required via <url>`
/// (auth-globalprotect.c:147) → the login URL for the Client.
pub fn saml_required(line: &str) -> Option<&str> {
    let rest = line.strip_prefix("SAML ")?;
    let (_, url) = rest.split_once(" authentication is required via ")?;
    let url = url.trim_end();
    (plain(url) && url.starts_with("https://")).then_some(url)
}

/// GP SAML cookie names the Client may return (§C.engine T25); `token` = CAS callback (T46),
/// sent by openconnect as the login form field of that name (auth-globalprotect.c:195).
const GP_SAML_COOKIES: [&str; 3] = ["prelogin-cookie", "portal-userauthcookie", "token"];

/// The `cookie` answer `<name>=<value>` of a `saml` prompt: GP → (`--usergroup`
/// value, stdin line), Forti → (None, `SVPNCOOKIE=<value>` for the tunnel's
/// stdin). `at_gateway`: GP asked during the gateway login, not the portal.
pub fn saml_cookie(
    flavor: Flavor,
    answer: &str,
    at_gateway: bool,
) -> Option<(Option<String>, Zeroizing<String>)> {
    let (name, value) = answer.split_once('=')?;
    if value.is_empty() || value.contains(['\r', '\n', '\0']) {
        return None;
    }
    match flavor {
        Flavor::Gp if GP_SAML_COOKIES.contains(&name) => {
            let stage = if at_gateway { "gateway" } else { "portal" };
            Some((
                Some(format!("{stage}:{name}")),
                Zeroizing::new(value.to_owned()),
            ))
        }
        Flavor::Forti if name == "SVPNCOOKIE" => {
            Some((None, Zeroizing::new(format!("SVPNCOOKIE={value}"))))
        }
        _ => None,
    }
}

fn field(name: &str, secret: bool, one_time: bool, blob: bool) -> PromptField {
    PromptField {
        name: name.into(),
        label: None,
        secret,
        one_time,
        blob,
    }
}

fn request(kind: PromptKind, fields: Vec<PromptField>, login_url: Option<String>) -> PromptRequest {
    PromptRequest {
        kind,
        fields,
        login_url,
        saml_server: None,
        gp_stage: None,
    }
}

pub fn certificate_prompt() -> PromptRequest {
    request(
        PromptKind::Certificate,
        vec![
            field("cert", true, false, true),
            field("key", true, false, true),
        ],
        None,
    )
}

pub fn password_prompt() -> PromptRequest {
    request(
        PromptKind::Password,
        vec![
            field("username", false, false, false),
            field("password", true, false, false),
        ],
        None,
    )
}

/// Gateway message (untrusted) shown as the field label, cleaned + capped.
pub fn otp_prompt(message: Option<&str>) -> PromptRequest {
    let mut otp = field("otp", true, true, false);
    otp.label = message
        .map(|m| {
            m.chars()
                .filter(|c| !c.is_control())
                .take(200)
                .collect::<String>()
                .trim()
                .to_owned()
        })
        .filter(|m| !m.is_empty());
    request(PromptKind::Otp, vec![otp], None)
}

/// GP: username (non-secret) + cookie; Forti: cookie only. `saml_server`:
/// origin of the stage's Target (`Target::origin`), whose cookie the Client takes.
/// GP: `at_gateway` → `gp_stage` (T46: the GUI's own prelogin path).
pub fn saml_prompt(
    flavor: Flavor,
    login_url: String,
    saml_server: String,
    at_gateway: bool,
) -> PromptRequest {
    let mut fields = Vec::new();
    if flavor == Flavor::Gp {
        fields.push(field("username", false, false, false));
    }
    fields.push(field("cookie", true, true, false));
    let mut req = request(PromptKind::Saml, fields, Some(login_url));
    req.saml_server = Some(saml_server);
    if flavor == Flavor::Gp {
        req.gp_stage = Some(if at_gateway {
            GpStage::Gateway
        } else {
            GpStage::Portal
        });
    }
    req
}

/// What one hook report means for the session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HookEvent {
    /// `connect` / `reconnect`: apply this.
    Configured {
        pushed: Pushed,
        /// `CISCO_SPLIT_EXC*` entries dropped (no slot in Pushed, logged).
        excluded: usize,
    },
    /// `attempt-reconnect`: openconnect retries in process (tun kept).
    Reconnecting,
    /// `pre-init`, `disconnect`: nothing to do.
    Ignore,
}

/// Cap on split list counts (a Gateway could claim millions).
const MAX_SPLIT: usize = 1024;

fn count(r: &engine_hook::Report, key: &str) -> Result<usize, String> {
    match r.get(key) {
        None => Ok(0),
        Some(v) => v
            .trim()
            .parse::<usize>()
            .ok()
            .filter(|n| *n <= MAX_SPLIT)
            .ok_or_else(|| format!("{key}: bad count")),
    }
}

fn split_routes(
    r: &engine_hook::Report,
    prefix: &str,
    v6: bool,
    out: &mut Vec<IpNet>,
) -> Result<(), String> {
    for i in 0..count(r, prefix)? {
        let addr = r
            .get(&format!("{prefix}_{i}_ADDR"))
            .ok_or_else(|| format!("{prefix}_{i}_ADDR missing"))?;
        let len = r
            .get(&format!("{prefix}_{i}_MASKLEN"))
            .ok_or_else(|| format!("{prefix}_{i}_MASKLEN missing"))?;
        let len: u8 = len
            .trim()
            .parse()
            .map_err(|_| format!("{prefix}_{i}_MASKLEN"))?;
        let ip: IpAddr = addr
            .trim()
            .parse()
            .map_err(|_| format!("{prefix}_{i}_ADDR"))?;
        if ip.is_ipv6() != v6 {
            return Err(format!("{prefix}_{i}_ADDR: wrong family"));
        }
        let net = IpNet::new(ip, len)
            .map_err(|_| format!("{prefix}_{i}_MASKLEN"))?
            .trunc();
        if !out.contains(&net) {
            out.push(net);
        }
    }
    Ok(())
}

fn addrs(v: Option<&String>) -> Result<Vec<IpAddr>, String> {
    v.map(|s| {
        s.split_whitespace()
            .map(|a| a.parse::<IpAddr>().map_err(|_| format!("bad DNS {a}")))
            .collect()
    })
    .unwrap_or_else(|| Ok(Vec::new()))
}

/// Hook report → event. `tun`: the interface the tunnel was given;
/// `TUNDEV` must match. `login`: HOST (GP: chosen gateway) + RESOLVE IP.
pub fn hook_event(r: &engine_hook::Report, tun: &str, login: &Login) -> Result<HookEvent, String> {
    match r.get("reason").map(String::as_str) {
        Some("connect" | "reconnect") => {}
        Some("attempt-reconnect") => return Ok(HookEvent::Reconnecting),
        Some("pre-init" | "disconnect") => return Ok(HookEvent::Ignore),
        other => return Err(format!("reason {other:?}")),
    }
    if let Some(dev) = r.get("TUNDEV")
        && dev != tun
    {
        return Err(format!("TUNDEV {dev} is not {tun}"));
    }
    let mut p = Pushed {
        gateway: Some(login.host.clone()),
        ..Pushed::default()
    };
    if let Some(a) = r.get("INTERNAL_IP4_ADDRESS") {
        let ip = a.trim().parse().map_err(|_| "INTERNAL_IP4_ADDRESS")?;
        let len = match r.get("INTERNAL_IP4_NETMASKLEN") {
            Some(l) => l.trim().parse().map_err(|_| "INTERNAL_IP4_NETMASKLEN")?,
            None => 32,
        };
        p.addresses.push(
            Ipv4Net::new(ip, len)
                .map_err(|_| "INTERNAL_IP4_NETMASKLEN")?
                .into(),
        );
    }
    if let Some(a) = r.get("INTERNAL_IP6_ADDRESS") {
        let ip = a.trim().parse().map_err(|_| "INTERNAL_IP6_ADDRESS")?;
        // INTERNAL_IP6_NETMASK = `addr/prefix` (script.c:347).
        let len = match r
            .get("INTERNAL_IP6_NETMASK")
            .and_then(|m| m.rsplit_once('/'))
        {
            Some((_, l)) => l.trim().parse().map_err(|_| "INTERNAL_IP6_NETMASK")?,
            None => 128,
        };
        p.addresses.push(
            Ipv6Net::new(ip, len)
                .map_err(|_| "INTERNAL_IP6_NETMASK")?
                .into(),
        );
    }
    if p.addresses.is_empty() {
        return Err("no INTERNAL_IP4_ADDRESS or INTERNAL_IP6_ADDRESS".into());
    }
    // §C.engine T25: no IPv4 split-include → 0.0.0.0/0, plus ::/0 when an
    // IPv6 address came and no IPv6 split-include either. Any default route
    // makes the Tunnel Full (admission), so an IPv4 split list keeps it split.
    let has_v6 = p.addresses.iter().any(|a| a.addr().is_ipv6());
    split_routes(r, "CISCO_SPLIT_INC", false, &mut p.routes)?;
    split_routes(r, "CISCO_IPV6_SPLIT_INC", true, &mut p.routes)?;
    let (v4_inc, v6_inc) = (
        count(r, "CISCO_SPLIT_INC")?,
        count(r, "CISCO_IPV6_SPLIT_INC")?,
    );
    if v4_inc == 0 && v6_inc == 0 {
        if p.addresses.iter().any(|a| a.addr().is_ipv4()) {
            p.routes.push("0.0.0.0/0".parse().expect("literal"));
        }
        if has_v6 {
            p.routes.push("::/0".parse().expect("literal"));
        }
    }
    let excluded = count(r, "CISCO_SPLIT_EXC")?;
    p.dns_servers = addrs(r.get("INTERNAL_IP4_DNS"))?;
    p.dns_servers.extend(addrs(r.get("INTERNAL_IP6_DNS"))?);
    p.dns_domains = dns_domains(
        [r.get("CISCO_SPLIT_DNS"), r.get("CISCO_DEF_DOMAIN")]
            .into_iter()
            .flatten()
            .map(String::as_str),
    );
    p.gateway_addr = login
        .resolved_ip()
        .or_else(|| r.get("VPNGATEWAY").and_then(|g| g.trim().parse().ok()));
    Ok(HookEvent::Configured {
        pushed: p,
        excluded,
    })
}

/// Which process a line or exit came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Phase {
    Login,
    Tunnel,
}

/// Lines that decide a class whatever comes after (most specific first).
/// Not `Server certificate verify failed`: with `--servercert` openconnect
/// prints it on every connect (CA check) before the pin accepts (B21).
/// Pin mismatch with `--servercert` = main.c:2613 (B27); `failed
/// verification` = main.c:2622, the no-pin CA failure.
const UNCLASSIFIED: [&str; 5] = [
    "specified via --servercert match server's certificate",
    "failed verification",
    "HIP check or report failed",
    "Set up tun device failed",
    "GlobalProtect portal configuration lists no gateway servers",
];
const TRANSPORT: [&str; 7] = [
    "Cookie was rejected by server",
    "Session terminated by server",
    "Cookie is no longer valid",
    "getaddrinfo failed for host",
    "Failed to connect to host",
    "Failed to open HTTPS connection to",
    "Failed to reconnect to host",
];

/// A failed in-process reconnect attempt: openconnect sleeps before the
/// next one (`sleep %ds, remaining timeout %ds`, ssl.c ssl_reconnect).
pub fn reconnect_attempt_failed(line: &str) -> bool {
    line.starts_with("sleep ") && line.contains("s, remaining timeout ")
}

/// Collects what output says about a failure; decides at exit.
#[derive(Debug, Default)]
pub struct Classifier {
    unclassified: bool,
    unsupported: bool,
    rejected: bool,
    transport: bool,
}

impl Classifier {
    /// Any output line, either stream.
    pub fn line(&mut self, text: &str) {
        if UNCLASSIFIED.iter().any(|p| text.contains(p)) {
            self.unclassified = true;
        } else if text.contains(" authentication is required via ") && saml_required(text).is_none()
        {
            // SAML POST (`data:text/html;base64,…`) or a non-https URL: no
            // Client may open it (V32).
            self.unsupported = true;
        } else if TRANSPORT.iter().any(|p| text.contains(p)) {
            self.transport = true;
        }
    }

    /// The login form came back ([`PromptAction::Rejected`]).
    pub fn rejected(&mut self) {
        self.rejected = true;
    }

    /// Class of an unrequested exit; None → crash (V34). A login exit 0
    /// is not a failure: the caller parses its output instead.
    pub fn exit(&self, phase: Phase, code: Option<i32>) -> Option<FailureClass> {
        if self.unclassified {
            return Some(FailureClass::Unclassified);
        }
        if self.unsupported {
            return Some(FailureClass::UnsupportedInput);
        }
        match phase {
            Phase::Login if self.rejected => Some(FailureClass::Auth),
            // Cookie rejected (main.c:2481).
            Phase::Tunnel if code == Some(2) => Some(FailureClass::Transport),
            _ if self.transport => Some(FailureClass::Transport),
            _ => None,
        }
    }
}

/// Cookie-ish names whose value is redacted wherever it shows.
const COOKIE_KEYS: [&str; 6] = [
    "SVPNCOOKIE",
    "token",
    "portal-prelogonuserauthcookie",
    "portal-userauthcookie",
    "prelogin-cookie",
    "authcookie",
];

/// Line with every `secret` and every cookie pattern value replaced by
/// `<redacted>` (V6). A `COOKIE=` line goes whole.
pub fn redact<'a, S: AsRef<str>>(line: &'a str, secrets: &[S]) -> Cow<'a, str> {
    if line.trim_start().starts_with("COOKIE=") {
        return Cow::Borrowed("COOKIE=<redacted>");
    }
    let mut out = Cow::Borrowed(line);
    for s in secrets {
        let s = s.as_ref();
        if !s.is_empty() && out.contains(s) {
            out = Cow::Owned(out.replace(s, "<redacted>"));
        }
    }
    for key in COOKIE_KEYS {
        if out.contains(key) {
            out = Cow::Owned(redact_key(&out, key));
        }
    }
    out
}

/// After each `key`, skip one separator (`=`, `>`, `:`, space) and blank
/// the run up to a delimiter.
fn redact_key(line: &str, key: &str) -> String {
    const END: &[char] = &['&', ';', '<', '"', '\'', ' ', '\t', ','];
    let mut out = String::with_capacity(line.len());
    let mut rest = line;
    while let Some(i) = rest.find(key) {
        out.push_str(&rest[..i + key.len()]);
        rest = &rest[i + key.len()..];
        let sep = rest
            .chars()
            .next()
            .filter(|c| matches!(c, '=' | '>' | ':' | ' '));
        if let Some(c) = sep {
            out.push(c);
            rest = &rest[c.len_utf8()..];
            let rest_trim = rest.trim_start_matches(' ');
            out.push_str(&rest[..rest.len() - rest_trim.len()]);
            rest = rest_trim;
            let end = rest.find(END).unwrap_or(rest.len());
            if end > 0 {
                out.push_str("<redacted>");
            }
            rest = &rest[end..];
        }
    }
    out.push_str(rest);
    out
}

#[cfg(test)]
#[path = "codec_tests.rs"]
mod tests;
