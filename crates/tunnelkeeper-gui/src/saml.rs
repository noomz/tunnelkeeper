//! SAML built-in window rules (§C.gui T32, V32). Pure: no Tauri or WebKit types.
//!
//! The window loads the IdP pages of a SAML prompt. What it may load, and where a cookie may
//! come from, is decided here: https only, one exception (a `globalprotectcallback:` redirect,
//! taken as a result, never loaded), and results only from the prompt's `saml_server` origin.
//! Browser-first (T46, V46): the GUI's own GP prelogin and the Forti `127.0.0.1:8020` redirect are
//! parsed here too; which prompt a browser result may answer is the agent's rule.
//! Values (cookies, usernames) are never logged; only their length.

use std::fmt;
use std::net::Ipv6Addr;

use base64::Engine as _;
use tunnelkeeper_api::wire::{AnswerValues, GpStage, PromptInfo, PromptKind};
use url::Url;
use zeroize::Zeroizing;

/// Cookie values longer than this are refused (a Gateway cookie is well under 1 KiB).
const VALUE_MAX: usize = 4096;
const USERNAME_MAX: usize = 256;
/// A callback payload or HTML document longer than this is not read.
const DOC_MAX: usize = 1 << 20;

pub const GP_CALLBACK_SCHEME: &str = "globalprotectcallback";
const GP_COOKIES: [&str; 2] = ["prelogin-cookie", "portal-userauthcookie"];
const FORTI_COOKIE: &str = "SVPNCOOKIE";

/// The prompt's `saml_server`: the https origin whose cookie is wanted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Server {
    host: String,
    port: u16,
}

impl Server {
    /// `https://host[:port]` with nothing else (path `/` allowed). Anything else: no Server, the
    /// window is not offered.
    pub fn parse(s: &str) -> Option<Self> {
        let u = Url::parse(s).ok()?;
        let plain = u.scheme() == "https"
            && u.username().is_empty()
            && u.password().is_none()
            && u.path() == "/"
            && u.query().is_none()
            && u.fragment().is_none();
        if !plain {
            return None;
        }
        Some(Self {
            host: u.host_str()?.to_ascii_lowercase(),
            port: u.port_or_known_default()?,
        })
    }

    /// `https://host[:port]<path>` on this origin; `path` starts with `/`, may hold a query.
    pub fn url(&self, path: &str) -> Option<Url> {
        let port = if self.port == 443 {
            String::new()
        } else {
            format!(":{}", self.port)
        };
        Url::parse(&format!("https://{}{port}{path}", self.host)).ok()
    }

    /// The host as the user knows it (window text).
    pub fn host(&self) -> &str {
        &self.host
    }

    /// Same origin: https, same host (case-insensitive), same port.
    pub fn matches(&self, u: &Url) -> bool {
        u.scheme() == "https"
            && u.host_str()
                .is_some_and(|h| h.eq_ignore_ascii_case(&self.host))
            && u.port_or_known_default() == Some(self.port)
    }

    /// A cookie of this host only. A parent-domain cookie (`Domain=corp.com`) could be set by any
    /// sibling page of the login flow (an IdP at `idp.corp.com`), so it is not taken.
    fn cookie_domain_ok(&self, domain: &str) -> bool {
        if let Some(host_v6) = self
            .host
            .strip_prefix('[')
            .and_then(|s| s.strip_suffix(']'))
            .and_then(|s| s.parse::<Ipv6Addr>().ok())
        {
            let raw = domain
                .strip_prefix('[')
                .and_then(|s| s.strip_suffix(']'))
                .unwrap_or(domain);
            return raw.parse::<Ipv6Addr>().ok() == Some(host_v6);
        }
        domain.eq_ignore_ascii_case(&self.host)
    }
}

/// What the window does with a navigation.
#[derive(Debug, PartialEq, Eq)]
pub enum Nav {
    Load,
    Block,
    /// `globalprotectcallback:<payload>`: not loaded; a result if the page asking for it is
    /// the `saml_server` origin (`callback_allowed`).
    GpCallback(Zeroizing<String>),
}

/// V32: https only. `about:blank` / `about:srcdoc` hold no remote content (IdP iframes).
pub fn navigation(u: &Url) -> Nav {
    match u.scheme() {
        "https" => Nav::Load,
        "about" if matches!(u.as_str(), "about:blank" | "about:srcdoc") => Nav::Load,
        s if s.eq_ignore_ascii_case(GP_CALLBACK_SCHEME) => {
            let payload = u.as_str()[s.len() + 1..].trim_start_matches('/');
            Nav::GpCallback(Zeroizing::new(payload.to_owned()))
        }
        _ => Nav::Block,
    }
}

/// The one non-https exception: a `globalprotectcallback:` redirect from the `saml_server`
/// page itself (the Gateway's final redirect), never from the IdP.
pub fn callback_allowed(server: &Server, current_page: Option<&Url>) -> bool {
    current_page.is_some_and(|p| server.matches(p))
}

/// A GP SAML result: answers the `saml` prompt (`username`, `cookie` = `<name>=<value>`).
pub struct GpResult {
    cookie_name: &'static str,
    value: Zeroizing<String>,
    username: String,
}

impl fmt::Debug for GpResult {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GpResult")
            .field("cookie_name", &self.cookie_name)
            .field("value_len", &self.value.len())
            .field("username_len", &self.username.len())
            .finish()
    }
}

impl GpResult {
    pub fn answer(&self) -> AnswerValues {
        let mut a = AnswerValues::default();
        a.0.insert("username".into(), self.username.clone());
        a.0.insert(
            "cookie".into(),
            format!("{}={}", self.cookie_name, self.value.as_str()),
        );
        a
    }
}

fn value_ok(v: &str) -> bool {
    (1..=VALUE_MAX).contains(&v.len()) && v.bytes().all(|b| b.is_ascii_graphic() && b != b';')
}

fn username_ok(u: &str) -> bool {
    (1..=USERNAME_MAX).contains(&u.len()) && !u.chars().any(char::is_control)
}

/// GP result fields by name, wherever they came from. `saml-auth-status` other than 1 = failed
/// login; `empty` = GP placeholder for no cookie.
fn gp_fields(get: impl Fn(&str) -> Option<String>) -> Option<GpResult> {
    if let Some(s) = get("saml-auth-status")
        && s.trim() != "1"
    {
        return None;
    }
    let username = get("saml-username")?.trim().to_owned();
    if !username_ok(&username) {
        return None;
    }
    GP_COOKIES.iter().find_map(|&name| {
        let v = Zeroizing::new(get(name)?.trim().to_owned());
        (value_ok(&v) && v.as_str() != "empty").then(|| GpResult {
            cookie_name: name,
            value: v,
            username: username.clone(),
        })
    })
}

/// GP response headers (`prelogin-cookie` / `portal-userauthcookie`, `saml-username`,
/// `saml-auth-status`) of a response from the `saml_server` origin.
pub fn gp_from_headers(
    server: &Server,
    url: &Url,
    headers: &[(String, String)],
) -> Option<GpResult> {
    if !server.matches(url) {
        return None;
    }
    gp_fields(|name| {
        headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.clone())
    })
}

/// First `<tag>…</tag>` text in a document.
fn tag(doc: &str, name: &str) -> Option<String> {
    let open = format!("<{name}>");
    let close = format!("</{name}>");
    let start = doc.find(&open)? + open.len();
    let len = doc[start..].find(&close)?;
    Some(doc[start..start + len].to_owned())
}

/// GP HTML-comment form (`<!-- <saml-auth-status>1</saml-auth-status><prelogin-cookie>…</prelogin-cookie>
/// <saml-username>…</saml-username> -->`) of a page from the `saml_server` origin.
pub fn gp_from_html(server: &Server, url: &Url, html: &str) -> Option<GpResult> {
    if !server.matches(url) || html.len() > DOC_MAX {
        return None;
    }
    gp_fields(|name| tag(html, name))
}

fn percent_decode(s: &str) -> Option<String> {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' {
            let hex = std::str::from_utf8(b.get(i + 1..i + 3)?).ok()?;
            out.push(u8::from_str_radix(hex, 16).ok()?);
            i += 3;
        } else {
            out.push(b[i]);
            i += 1;
        }
    }
    String::from_utf8(out).ok()
}

/// What a `globalprotectcallback:` payload says.
#[derive(Debug)]
pub enum Callback {
    Ok(GpResult),
    /// The Gateway says the login failed (`saml-auth-status` ≠ 1, CAS `cas-as` ≠ 1).
    Failed,
    /// Not a GP result at all.
    Invalid,
}

/// `globalprotectcallback:` payload: base64 of the HTML-comment form, or CAS
/// `cas-as=1&un=<user>&token=<t>` (T46; may arrive percent-encoded whole) → `cookie` = `token=<t>`.
/// Where it came from is the caller's check (`callback_allowed`, or V46 binding).
pub fn gp_callback(payload: &str) -> Callback {
    if payload.len() > DOC_MAX {
        return Callback::Invalid;
    }
    let Some(p) = percent_decode(payload).map(Zeroizing::new) else {
        return Callback::Invalid;
    };
    let p = p.trim();
    if p.starts_with("cas-as=") {
        return cas(p);
    }
    let raw = base64::engine::general_purpose::STANDARD
        .decode(p)
        .or_else(|_| base64::engine::general_purpose::URL_SAFE.decode(p))
        .ok()
        .map(Zeroizing::new);
    let Some(doc) = raw.and_then(|r| String::from_utf8(r.to_vec()).ok().map(Zeroizing::new)) else {
        return Callback::Invalid;
    };
    if tag(&doc, "saml-auth-status").is_some_and(|s| s.trim() != "1") {
        return Callback::Failed;
    }
    gp_fields(|name| tag(&doc, name)).map_or(Callback::Invalid, Callback::Ok)
}

fn cas(query: &str) -> Callback {
    let mut status = None;
    let mut username = None;
    let mut token = None;
    for (k, v) in url::form_urlencoded::parse(query.as_bytes()) {
        match k.as_ref() {
            "cas-as" => status = Some(v.into_owned()),
            "un" => username = Some(v.trim().to_owned()),
            "token" => token = Some(Zeroizing::new(v.trim().to_owned())),
            _ => {}
        }
    }
    if status.as_deref() != Some("1") {
        return Callback::Failed;
    }
    match (username, token) {
        (Some(u), Some(t)) if username_ok(&u) && value_ok(&t) => Callback::Ok(GpResult {
            cookie_name: "token",
            value: t,
            username: u,
        }),
        _ => Callback::Invalid,
    }
}

/// The built-in window's callback (T32): a result or nothing.
pub fn gp_from_callback(payload: &str) -> Option<GpResult> {
    match gp_callback(payload) {
        Callback::Ok(r) => Some(r),
        Callback::Failed | Callback::Invalid => None,
    }
}

// ---- browser-first (T46, V46) ----

/// `clientos` as openconnect sends it (auth-globalprotect.c `gpst_os_name`).
const GP_CLIENTOS: &str = if cfg!(target_os = "macos") {
    "Mac"
} else {
    "Linux"
};

/// Form body of the GUI's own GP prelogin: asks for the default-browser flow.
pub const GP_PRELOGIN_BODY: &str = "ipv6-support=yes&default-browser=4&cas-support=yes";

/// The GP prelogin URL of a stage on the prompt's `saml_server`.
pub fn gp_prelogin_url(server: &Server, stage: GpStage) -> Option<Url> {
    let dir = match stage {
        GpStage::Portal => "global-protect",
        GpStage::Gateway => "ssl-vpn",
    };
    server.url(&format!(
        "/{dir}/prelogin.esp?tmp=tmp&clientVer=4100&clientos={GP_CLIENTOS}"
    ))
}

/// What the GP prelogin reply offers.
#[derive(Debug, PartialEq, Eq)]
pub enum Prelogin {
    /// `saml-default-browser=yes`, REDIRECT binding: the https IdP URL for the browser.
    Browser(Url),
    /// Anything else (no browser flag, POST binding, error status, not SAML): built-in window.
    NotOffered,
}

pub fn gp_prelogin(xml: &str) -> Prelogin {
    if xml.len() > DOC_MAX {
        return Prelogin::NotOffered;
    }
    let field = |name| tag(xml, name).map(|s| s.trim().to_owned());
    let offered = field("status").is_some_and(|s| s.eq_ignore_ascii_case("success"))
        && field("saml-default-browser").is_some_and(|s| s.eq_ignore_ascii_case("yes"))
        && field("saml-auth-method").is_some_and(|s| s.eq_ignore_ascii_case("redirect"));
    if !offered {
        return Prelogin::NotOffered;
    }
    field("saml-request")
        .and_then(|b| base64::engine::general_purpose::STANDARD.decode(b).ok())
        .and_then(|raw| String::from_utf8(raw).ok())
        .and_then(|s| Url::parse(s.trim()).ok())
        .filter(|u| u.scheme() == "https")
        .map_or(Prelogin::NotOffered, Prelogin::Browser)
}

/// Forti: the prompt's `login_url` (`/remote/saml/start[?realm=]`) with `redirect=1`, which makes
/// the Gateway end the login at `http://127.0.0.1:8020/?id=<id>`.
pub fn forti_browser_url(login_url: &Url) -> Url {
    let mut u = login_url.clone();
    u.query_pairs_mut().append_pair("redirect", "1");
    u
}

/// Forti: where the GUI trades the browser's `id` for `SVPNCOOKIE`.
pub fn forti_auth_id_url(server: &Server, id: &str) -> Option<Url> {
    let mut u = server.url("/remote/saml/auth_id")?;
    u.query_pairs_mut().append_pair("id", id);
    Some(u)
}

/// The id of a request to the local 8020 listener: `GET /?id=<id> HTTP/1.x`. None = any other.
pub fn forti_local_id(head: &str) -> Option<Zeroizing<String>> {
    let line = head.lines().next()?;
    let mut parts = line.split(' ');
    let (method, target, version) = (parts.next()?, parts.next()?, parts.next()?);
    if method != "GET" || !version.starts_with("HTTP/1.") || parts.next().is_some() {
        return None;
    }
    let u = Url::parse(&format!("http://127.0.0.1{target}")).ok()?;
    if !target.starts_with('/') || u.path() != "/" {
        return None;
    }
    let id = u
        .query_pairs()
        .find(|(k, _)| k == "id")
        .map(|(_, v)| Zeroizing::new(v.into_owned()))?;
    (value_ok(&id) && id.len() <= 1024).then_some(id)
}

/// Forti `auth_id` reply `Set-Cookie` headers → `SVPNCOOKIE` of the Gateway host only (no
/// `Domain` attribute, or one naming this host).
pub fn forti_from_set_cookie<'a>(
    server: &Server,
    headers: impl IntoIterator<Item = &'a str>,
) -> Option<AnswerValues> {
    headers.into_iter().find_map(|h| {
        let mut attrs = h.split(';');
        let (name, value) = attrs.next()?.split_once('=')?;
        if name.trim() != FORTI_COOKIE || !value_ok(value.trim()) {
            return None;
        }
        let host_only = attrs.all(|a| match a.split_once('=') {
            Some((k, d)) if k.trim().eq_ignore_ascii_case("domain") => {
                server.cookie_domain_ok(d.trim().trim_start_matches('.'))
            }
            _ => true,
        });
        host_only.then(|| {
            let mut a = AnswerValues::default();
            a.0.insert("cookie".into(), format!("{FORTI_COOKIE}={}", value.trim()));
            a
        })
    })
}

/// What the built-in window opens for a SAML prompt.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Target {
    pub login_url: Url,
    pub server: Server,
    /// GP: the answer needs `username` (from `saml-username`); Forti: `cookie` only.
    pub gp: bool,
    /// GP: the stage that asked (T46: own prelogin path). None from older Daemons.
    pub stage: Option<GpStage>,
}

/// The built-in window for a prompt, when it may open one: SAML, https `login_url`, a valid
/// `saml_server` (older Daemons send none → the typed form). GP prompts carry `username`.
pub fn target(p: &PromptInfo) -> Option<Target> {
    if p.kind != PromptKind::Saml || !p.fields.iter().any(|f| f.name == "cookie") {
        return None;
    }
    let login_url = Url::parse(p.login_url.as_deref()?)
        .ok()
        .filter(|u| u.scheme() == "https")?;
    Some(Target {
        login_url,
        server: Server::parse(p.saml_server.as_deref()?)?,
        gp: p.fields.iter().any(|f| f.name == "username"),
        stage: p.gp_stage,
    })
}

/// One cookie of the window's store.
pub struct Cookie {
    pub name: String,
    pub value: Zeroizing<String>,
    pub domain: String,
}

/// Forti: `SVPNCOOKIE` of the `saml_server` host itself → the `cookie` answer.
pub fn forti_from_cookies(server: &Server, cookies: &[Cookie]) -> Option<AnswerValues> {
    let c = cookies.iter().find(|c| {
        c.name == FORTI_COOKIE && server.cookie_domain_ok(&c.domain) && value_ok(&c.value)
    })?;
    let mut a = AnswerValues::default();
    a.0.insert(
        "cookie".into(),
        format!("{FORTI_COOKIE}={}", c.value.as_str()),
    );
    Some(a)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn u(s: &str) -> Url {
        Url::parse(s).unwrap()
    }

    fn server() -> Server {
        Server::parse("https://VPN.example.com:8443").unwrap()
    }

    /// V32: what the window loads, and which origin a result may come from.
    #[test]
    fn saml_url_checks() {
        // Navigation: https only; the GP callback is a result, never loaded.
        assert_eq!(navigation(&u("https://idp.example/sso")), Nav::Load);
        assert_eq!(navigation(&u("about:blank")), Nav::Load);
        for bad in [
            "http://idp.example/sso",
            "file:///etc/passwd",
            "data:text/html;base64,PGgxPg==",
            "javascript:alert(1)",
            "blob:https://idp.example/1",
            "about:config",
            "tauri://localhost/prompt.html",
        ] {
            assert_eq!(navigation(&u(bad)), Nav::Block, "{bad}");
        }
        assert!(matches!(
            navigation(&u("globalprotectcallback:QUJD")),
            Nav::GpCallback(p) if p.as_str() == "QUJD"
        ));
        assert!(matches!(
            navigation(&u("GlobalProtectCallback://QUJD")),
            Nav::GpCallback(p) if p.as_str() == "QUJD"
        ));

        // saml_server: https origin, nothing else.
        for bad in [
            "http://vpn.example.com",
            "https://vpn.example.com/path",
            "https://u@vpn.example.com",
            "https://vpn.example.com/?q=1",
            "vpn.example.com",
            "",
        ] {
            assert!(Server::parse(bad).is_none(), "{bad}");
        }
        assert!(
            Server::parse("https://vpn.example.com/")
                .unwrap()
                .matches(&u("https://vpn.example.com/acs"))
        );
        let s = server();
        assert!(s.matches(&u("https://vpn.EXAMPLE.com:8443/global-protect/acs")));
        for other in [
            "https://vpn.example.com/acs",
            "http://vpn.example.com:8443/acs",
            "https://evil.example.com:8443/acs",
            "https://vpn.example.com.evil.net:8443/acs",
        ] {
            assert!(!s.matches(&u(other)), "{other}");
        }

        // IP-literal saml_server (IPv4 and IPv6).
        let v4 = Server::parse("https://127.0.0.1:8444").unwrap();
        assert!(v4.matches(&u("https://127.0.0.1:8444/remote/saml/auth_id")));
        for other in [
            "https://127.0.0.1/remote/saml/auth_id",
            "http://127.0.0.1:8444/remote/saml/auth_id",
            "https://127.0.0.2:8444/remote/saml/auth_id",
            "https://localhost:8444/remote/saml/auth_id",
        ] {
            assert!(!v4.matches(&u(other)), "{other}");
        }
        let v6 = Server::parse("https://[::1]:8444").unwrap();
        assert!(v6.matches(&u("https://[::1]:8444/remote/saml/auth_id")));
        assert!(!v6.matches(&u("https://[::2]:8444/remote/saml/auth_id")));
        assert!(!v6.matches(&u("https://127.0.0.1:8444/remote/saml/auth_id")));

        // The callback exception holds only from the saml_server page.
        assert!(callback_allowed(
            &s,
            Some(&u("https://vpn.example.com:8443/acs"))
        ));
        assert!(callback_allowed(
            &v4,
            Some(&u("https://127.0.0.1:8444/acs"))
        ));
        assert!(!callback_allowed(&s, Some(&u("https://idp.example/sso"))));
        assert!(!callback_allowed(&v4, Some(&u("https://idp.example/sso"))));
        assert!(!callback_allowed(&s, None));
    }

    fn h(pairs: &[(&str, &str)]) -> Vec<(String, String)> {
        pairs
            .iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect()
    }

    #[test]
    fn gp_headers_answer_only_from_saml_server() {
        let s = server();
        let acs = u("https://vpn.example.com:8443/SAML20/SP/ACS");
        let hs = h(&[
            ("Saml-Auth-Status", "1"),
            ("prelogin-cookie", "PRE+LOGIN/val=="),
            ("saml-username", "bob@example.com"),
        ]);
        let r = gp_from_headers(&s, &acs, &hs).unwrap();
        let a = r.answer();
        assert_eq!(a.0["username"], "bob@example.com");
        assert_eq!(a.0["cookie"], "prelogin-cookie=PRE+LOGIN/val==");
        // Debug shows lengths only.
        let dbg = format!("{r:?}");
        assert!(!dbg.contains("PRE+LOGIN") && !dbg.contains("bob"), "{dbg}");

        assert!(gp_from_headers(&s, &u("https://idp.example/acs"), &hs).is_none());
        let failed = h(&[
            ("saml-auth-status", "-1"),
            ("prelogin-cookie", "x"),
            ("saml-username", "bob"),
        ]);
        assert!(gp_from_headers(&s, &acs, &failed).is_none());
        let portal = h(&[
            ("prelogin-cookie", "empty"),
            ("portal-userauthcookie", "PORTAL"),
            ("saml-username", "bob"),
        ]);
        assert_eq!(
            gp_from_headers(&s, &acs, &portal).unwrap().answer().0["cookie"],
            "portal-userauthcookie=PORTAL"
        );
        for bad in ["a b", "a;b", "a\r\nb", ""] {
            let hs = h(&[("prelogin-cookie", bad), ("saml-username", "bob")]);
            assert!(gp_from_headers(&s, &acs, &hs).is_none(), "{bad:?}");
        }
        let no_user = h(&[("prelogin-cookie", "x")]);
        assert!(gp_from_headers(&s, &acs, &no_user).is_none());
    }

    const COMMENT: &str = "<html><!-- <saml-auth-status>1</saml-auth-status>\
        <prelogin-cookie>COOKIE123</prelogin-cookie><saml-username>alice</saml-username>\
        <saml-slo>no</saml-slo> --></html>";

    #[test]
    fn gp_html_comment_and_callback() {
        let s = server();
        let acs = u("https://vpn.example.com:8443/SAML20/SP/ACS");
        let a = gp_from_html(&s, &acs, COMMENT).unwrap().answer();
        assert_eq!(a.0["username"], "alice");
        assert_eq!(a.0["cookie"], "prelogin-cookie=COOKIE123");
        assert!(gp_from_html(&s, &u("https://idp.example/"), COMMENT).is_none());
        assert!(gp_from_html(&s, &acs, "<html>login</html>").is_none());

        let b64 = base64::engine::general_purpose::STANDARD.encode(COMMENT);
        let a = gp_from_callback(&b64).unwrap().answer();
        assert_eq!(a.0["cookie"], "prelogin-cookie=COOKIE123");
        let pct = b64.replace('=', "%3D").replace('+', "%2B");
        assert!(gp_from_callback(&pct).is_some());
        assert!(gp_from_callback("not base64 !").is_none());
    }

    #[test]
    fn window_only_for_complete_saml_prompts() {
        use tunnelkeeper_api::wire::{PromptField, PromptId, TunnelId};
        let f = |name: &str| PromptField {
            name: name.into(),
            label: None,
            secret: name == "cookie",
            one_time: name == "cookie",
            blob: false,
        };
        let mut p = PromptInfo {
            id: PromptId::new(1, 1),
            tunnel: TunnelId::new(1, 1),
            kind: PromptKind::Saml,
            fields: vec![f("username"), f("cookie")],
            login_url: Some("https://idp.example/sso".into()),
            saml_server: Some("https://vpn.example.com".into()),
            gp_stage: None,
            expires_in_s: 300,
            requested_by: None,
        };
        let t = target(&p).unwrap();
        assert!(t.gp);
        assert!(t.server.matches(&u("https://vpn.example.com/acs")));
        p.fields = vec![f("cookie")];
        assert!(!target(&p).unwrap().gp);
        let mut q = p.clone();
        q.saml_server = None;
        assert!(target(&q).is_none());
        q = p.clone();
        q.login_url = Some("http://idp.example/sso".into());
        assert!(target(&q).is_none());
        q = p.clone();
        q.saml_server = Some("https://vpn.example.com/path".into());
        assert!(target(&q).is_none());
        q = p.clone();
        q.kind = PromptKind::Password;
        assert!(target(&q).is_none());
    }

    #[test]
    fn forti_cookie_from_saml_server_host_only() {
        let s = Server::parse("https://fw.example.com:10443").unwrap();
        let c = |name: &str, value: &str, domain: &str| Cookie {
            name: name.into(),
            value: Zeroizing::new(value.into()),
            domain: domain.into(),
        };
        let jar = [
            c("SVPNCOOKIE", "FROM_IDP", "idp.example"),
            c("other", "x", "fw.example.com"),
            c("SVPNCOOKIE", "GOOD", "fw.example.com"),
        ];
        assert_eq!(
            forti_from_cookies(&s, &jar).unwrap().0["cookie"],
            "SVPNCOOKIE=GOOD"
        );
        assert!(forti_from_cookies(&s, &[c("SVPNCOOKIE", "P", "FW.example.com")]).is_some());
        // Parent domain: a sibling page (IdP) could have set it.
        assert!(forti_from_cookies(&s, &[c("SVPNCOOKIE", "P", ".example.com")]).is_none());
        assert!(forti_from_cookies(&s, &[c("SVPNCOOKIE", "P", "example.com")]).is_none());
        assert!(forti_from_cookies(&s, &[c("SVPNCOOKIE", "P", "ample.com")]).is_none());
        assert!(forti_from_cookies(&s, &[c("SVPNCOOKIE", "P", "fw.example.com.evil")]).is_none());
        assert!(forti_from_cookies(&s, &[c("SVPNCOOKIE", "", "fw.example.com")]).is_none());
        assert!(forti_from_cookies(&s, &jar[..2]).is_none());
    }

    #[test]
    fn forti_cookie_from_ip_literal_saml_server() {
        let c = |name: &str, value: &str, domain: &str| Cookie {
            name: name.into(),
            value: Zeroizing::new(value.into()),
            domain: domain.into(),
        };

        let v4 = Server::parse("https://127.0.0.1:8444").unwrap();
        let jar = [
            c("SVPNCOOKIE", "FROM_IDP", "idp.example"),
            c("SVPNCOOKIE", "OTHER_IP", "127.0.0.2"),
            c("SVPNCOOKIE", "LOCALHOST", "localhost"),
            c("SVPNCOOKIE", "EMPTY_DOMAIN", ""),
            c("other", "x", "127.0.0.1"),
            c("SVPNCOOKIE", "GOOD_V4", "127.0.0.1"),
        ];
        assert_eq!(
            forti_from_cookies(&v4, &jar).unwrap().0["cookie"],
            "SVPNCOOKIE=GOOD_V4"
        );
        assert!(forti_from_cookies(&v4, &[c("SVPNCOOKIE", "P", ".127.0.0.1")]).is_none());
        assert!(forti_from_cookies(&v4, &jar[..5]).is_none());

        let v6 = Server::parse("https://[2001:db8::1]:10443").unwrap();
        assert_eq!(
            forti_from_cookies(&v6, &[c("SVPNCOOKIE", "BRACKETED", "[2001:db8::1]")])
                .unwrap()
                .0["cookie"],
            "SVPNCOOKIE=BRACKETED"
        );
        assert_eq!(
            forti_from_cookies(&v6, &[c("SVPNCOOKIE", "BARE", "2001:0DB8::1")])
                .unwrap()
                .0["cookie"],
            "SVPNCOOKIE=BARE"
        );
        for bad in [
            "[2001:db8::2]",
            "2001:db8::2",
            "[2001:db8::1",
            "127.0.0.1",
            "",
        ] {
            assert!(
                forti_from_cookies(&v6, &[c("SVPNCOOKIE", "P", bad)]).is_none(),
                "{bad:?}"
            );
        }
    }
}

#[cfg(test)]
mod browser_tests {
    use super::*;

    fn server(s: &str) -> Server {
        Server::parse(s).unwrap()
    }

    fn b64(s: &str) -> String {
        base64::engine::general_purpose::STANDARD.encode(s)
    }

    #[test]
    fn origin_urls() {
        let s = server("https://VPN.example.com");
        assert_eq!(
            gp_prelogin_url(&s, GpStage::Portal).unwrap().as_str(),
            format!(
                "https://vpn.example.com/global-protect/prelogin.esp?tmp=tmp&clientVer=4100&clientos={GP_CLIENTOS}"
            )
        );
        let s = server("https://gw.example.com:4443/");
        assert!(
            gp_prelogin_url(&s, GpStage::Gateway)
                .unwrap()
                .as_str()
                .starts_with("https://gw.example.com:4443/ssl-vpn/prelogin.esp?")
        );
        let s = server("https://[2001:db8::1]:10443");
        assert_eq!(
            forti_auth_id_url(&s, "a b&c").unwrap().as_str(),
            "https://[2001:db8::1]:10443/remote/saml/auth_id?id=a+b%26c"
        );
        let start = Url::parse("https://gw.example.com/remote/saml/start?realm=staff").unwrap();
        assert_eq!(
            forti_browser_url(&start).as_str(),
            "https://gw.example.com/remote/saml/start?realm=staff&redirect=1"
        );
    }

    #[test]
    fn gp_prelogin_reply() {
        let idp = "https://idp.example.com/sso?SAMLRequest=abc";
        let reply = |browser: &str, method: &str, req: &str| {
            format!(
                "<prelogin-response><status>Success</status><saml-auth-method>{method}</saml-auth-method>\
                 <saml-request>{req}</saml-request><saml-default-browser>{browser}</saml-default-browser></prelogin-response>"
            )
        };
        assert_eq!(
            gp_prelogin(&reply("yes", "REDIRECT", &b64(idp))),
            Prelogin::Browser(Url::parse(idp).unwrap())
        );
        for (b, m, r) in [
            ("no", "REDIRECT", b64(idp)),
            ("yes", "POST", b64("<html><form></form></html>")),
            ("yes", "REDIRECT", b64("http://idp.example.com/plain")),
            ("yes", "REDIRECT", b64("javascript:alert(1)")),
            ("yes", "REDIRECT", "%%%".into()),
        ] {
            assert_eq!(
                gp_prelogin(&reply(b, m, &r)),
                Prelogin::NotOffered,
                "{b} {m} {r}"
            );
        }
        assert_eq!(
            gp_prelogin(
                "<prelogin-response><status>Error</status><saml-default-browser>yes</saml-default-browser></prelogin-response>"
            ),
            Prelogin::NotOffered
        );
    }

    #[test]
    fn gp_callback_forms() {
        let ok = b64(
            "<html><!-- <saml-auth-status>1</saml-auth-status><prelogin-cookie>PC</prelogin-cookie><saml-username>ann</saml-username> --></html>",
        );
        let Callback::Ok(r) = gp_callback(&ok) else {
            panic!()
        };
        assert_eq!(r.answer().0["cookie"], "prelogin-cookie=PC");
        assert_eq!(r.answer().0["username"], "ann");

        let failed =
            b64("<saml-auth-status>-1</saml-auth-status><saml-username>ann</saml-username>");
        assert!(matches!(gp_callback(&failed), Callback::Failed));

        let Callback::Ok(r) = gp_callback("cas-as=1&un=ann%40corp.example&token=T0K") else {
            panic!()
        };
        assert_eq!(r.answer().0["cookie"], "token=T0K");
        assert_eq!(r.answer().0["username"], "ann@corp.example");
        // Whole payload percent-encoded (gpauth sees both).
        assert!(matches!(
            gp_callback("cas-as%3D1%26un%3Dann%26token%3DT0K"),
            Callback::Ok(_)
        ));
        assert!(matches!(
            gp_callback("cas-as=0&un=ann&token=T"),
            Callback::Failed
        ));
        for bad in [
            "cas-as=1&un=ann",
            "cas-as=1&token=T",
            "cas-as=1&un=ann&token=a;b",
            "not-base64!",
            "",
        ] {
            assert!(matches!(gp_callback(bad), Callback::Invalid), "{bad}");
        }
        // Debug never shows the values.
        let Callback::Ok(r) = gp_callback("cas-as=1&un=ann&token=SECRET") else {
            panic!()
        };
        assert!(!format!("{r:?}").contains("SECRET"));
    }

    #[test]
    fn forti_local_requests() {
        let id = |h: &str| forti_local_id(h).map(|z| z.to_string());
        assert_eq!(
            id("GET /?id=abc123 HTTP/1.1\r\nHost: 127.0.0.1:8020\r\n\r\n").as_deref(),
            Some("abc123")
        );
        assert_eq!(
            id("GET /?x=1&id=a%2Bb HTTP/1.0\r\n").as_deref(),
            Some("a+b")
        );
        for bad in [
            "POST /?id=abc HTTP/1.1",
            "GET /favicon.ico HTTP/1.1",
            "GET /other?id=abc HTTP/1.1",
            "GET /?id= HTTP/1.1",
            "GET /?id=a;b HTTP/1.1",
            "GET http://evil/?id=abc HTTP/1.1",
            "GET /?id=abc HTTP/1.1 extra",
            "",
        ] {
            assert_eq!(id(bad), None, "{bad}");
        }
        assert_eq!(id(&format!("GET /?id={} HTTP/1.1", "a".repeat(1025))), None);
    }

    #[test]
    fn forti_set_cookie() {
        let s = server("https://gw.example.com");
        let take = |hs: &[&str]| {
            forti_from_set_cookie(&s, hs.iter().copied()).map(|a| a.0["cookie"].clone())
        };
        assert_eq!(
            take(&["SVPNCOOKIE=v1; path=/; secure; httponly"]).as_deref(),
            Some("SVPNCOOKIE=v1")
        );
        assert_eq!(
            take(&["other=1", "SVPNCOOKIE=v2; Domain=gw.example.com"]).as_deref(),
            Some("SVPNCOOKIE=v2")
        );
        assert_eq!(take(&["SVPNCOOKIE=v3; Domain=.example.com"]), None);
        assert_eq!(take(&["SVPNCOOKIE=; path=/"]), None);
        assert_eq!(take(&["SVPNCOOKIEX=v"]), None);
        let ip = server("https://192.0.2.7:10443");
        assert!(forti_from_set_cookie(&ip, ["SVPNCOOKIE=v; path=/"]).is_some());
    }
}
