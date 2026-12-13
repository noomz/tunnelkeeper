//! SAML built-in window rules (§C.gui T32, V32). Pure: no Tauri or WebKit types.
//!
//! The window loads the IdP pages of a SAML prompt. What it may load, and where a cookie may
//! come from, is decided here: https only, one exception (a `globalprotectcallback:` redirect,
//! taken as a result, never loaded), and results only from the prompt's `saml_server` origin.
//! Values (cookies, usernames) are never logged; only their length.

use std::fmt;
use std::net::Ipv6Addr;

use base64::Engine as _;
use tunnelkeeper_api::wire::{AnswerValues, PromptInfo, PromptKind};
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

/// `globalprotectcallback:` payload = base64 of the HTML-comment form. The caller checked
/// `callback_allowed`.
pub fn gp_from_callback(payload: &str) -> Option<GpResult> {
    if payload.len() > DOC_MAX {
        return None;
    }
    let p = Zeroizing::new(percent_decode(payload)?);
    let raw = base64::engine::general_purpose::STANDARD
        .decode(p.trim())
        .or_else(|_| base64::engine::general_purpose::URL_SAFE.decode(p.trim()))
        .ok()
        .map(Zeroizing::new)?;
    let doc = Zeroizing::new(String::from_utf8(raw.to_vec()).ok()?);
    gp_fields(|name| tag(&doc, name))
}

/// What the built-in window opens for a SAML prompt.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Target {
    pub login_url: Url,
    pub server: Server,
    /// GP: the answer needs `username` (from `saml-username`); Forti: `cookie` only.
    pub gp: bool,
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
