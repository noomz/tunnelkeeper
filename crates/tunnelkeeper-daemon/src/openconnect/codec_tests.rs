use std::path::Path;

use tunnelkeeper_api::wire::PromptKind;
use tunnelkeeper_profile::{FortiSsl, Globalprotect};

use super::*;
use crate::engine::FailureClass;

const PIN: &str = "AB0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcd";
const FP: &str = "pin-sha256:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=";

fn gp(pin: Option<&str>) -> Globalprotect {
    Globalprotect {
        portal: "vpn.example.com".into(),
        gateway: None,
        hip: false,
        server_cert_sha256: pin.map(Into::into),
        client_cert: false,
    }
}

fn forti(realm: Option<&str>) -> FortiSsl {
    FortiSsl {
        gateway: "fw.example.com:10443".into(),
        realm: realm.map(Into::into),
        server_cert_sha256: None,
        client_cert: false,
        saml: false,
        saml_browser: false,
    }
}

fn strings(a: Vec<OsString>) -> Vec<String> {
    a.into_iter().map(|s| s.into_string().unwrap()).collect()
}

fn has(a: &[String], w: &[&str]) -> bool {
    a.windows(w.len()).any(|x| x == w)
}

fn login_lines(resolve: &str) -> Vec<String> {
    vec![
        "COOKIE='authcookie=0123&portal=GP&user=bob'".into(),
        "HOST='gw1.example.com'".into(),
        "CONNECT_URL='https://gw1.example.com/'".into(),
        format!("FINGERPRINT='{FP}'"),
        resolve.into(),
    ]
}

fn login(resolve: &str) -> Login {
    let lines = login_lines(resolve);
    parse_login(lines.iter().map(String::as_str)).unwrap()
}

fn opts(exe: &Path) -> TunnelOpts<'_> {
    TunnelOpts {
        tun: "tk0",
        user: "nobody",
        exe,
        reconnect_timeout_s: 900,
    }
}

/// V36: pin gives --servercert sha256:HEX (SPKI) and no --cafile; no pin
/// gives --cafile only; never the colon-less form; the tunnel is pinned to
/// the key seen at login, never a CA.
#[test]
fn servercert_pin_spki() {
    let ca = Path::new(CAFILE);
    let pinned = strings(login_args(&Target::globalprotect(&gp(Some(PIN))), ca, None));
    assert!(has(
        &pinned,
        &[
            "--servercert",
            &format!("sha256:{}", PIN.to_ascii_lowercase())
        ]
    ));
    assert!(!pinned.iter().any(|a| a == "--cafile"));

    let open = strings(login_args(&Target::globalprotect(&gp(None)), ca, None));
    assert!(has(&open, &["--cafile", CAFILE]));
    assert!(!open.iter().any(|a| a == "--servercert"));

    let exe = Path::new("/usr/libexec/tunnelkeeper/tunnelkeeper");
    let t = Target::globalprotect(&gp(Some(PIN)));
    let tunnel = strings(tunnel_args(&t, &login("RESOLVE="), &opts(exe)).unwrap());
    assert!(has(&tunnel, &["--servercert", FP]));
    assert!(!tunnel.iter().any(|a| a == "--cafile"));

    // Forti SAML (no login, B20): the login rule, never a seen key.
    let mut f = forti(None);
    f.saml = true;
    let ft = Target::forti_ssl(&f);
    let fl = Login::forti_saml(&ft, "SVPNCOOKIE=q", ca).unwrap();
    assert_eq!(fl.connect_url, "https://fw.example.com:10443");
    assert_eq!(fl.host, "fw.example.com:10443");
    let fo = strings(tunnel_args(&ft, &fl, &opts(exe)).unwrap());
    assert!(has(&fo, &["--cafile", CAFILE]));
    assert!(!fo.iter().any(|a| a == "--servercert"));
    f.server_cert_sha256 = Some(PIN.into());
    let ft = Target::forti_ssl(&f);
    let fl = Login::forti_saml(&ft, "SVPNCOOKIE=q", ca).unwrap();
    let fp = strings(tunnel_args(&ft, &fl, &opts(exe)).unwrap());
    assert!(has(
        &fp,
        &[
            "--servercert",
            &format!("sha256:{}", PIN.to_ascii_lowercase())
        ]
    ));
    assert!(!fp.iter().any(|a| a == "--cafile"));
    assert!(!fp.iter().any(|a| a.contains("SVPNCOOKIE")));

    // GP gateway-stage SAML: the re-login targets the chosen gateway.
    let g = Target::globalprotect(&gp(Some(PIN))).gateway_stage("gw2.example.com:8443");
    assert_eq!(g.url, "https://gw2.example.com:8443");
    assert_eq!(g.pin.as_deref(), Some(PIN));

    for a in [&pinned, &tunnel, &fo, &fp] {
        for w in a.windows(2).filter(|w| w[0] == "--servercert") {
            assert!(
                w[1].starts_with("sha256:") || w[1].starts_with("pin-sha256:"),
                "colon-less --servercert {:?}",
                w[1]
            );
        }
    }
}

#[test]
fn login_argv() {
    let ca = Path::new(CAFILE);
    let a = strings(login_args(&Target::globalprotect(&gp(None)), ca, None));
    assert_eq!(
        &a[..4],
        [
            "--authenticate",
            "--protocol=gp",
            "--non-inter",
            "--passwd-on-stdin"
        ]
    );
    assert_eq!(a.last().unwrap(), "https://vpn.example.com");
    assert!(!a.iter().any(|x| x == "-v" || x == "--verbose"));

    let mut g = gp(None);
    g.client_cert = true;
    let a = strings(login_args(
        &Target::globalprotect(&g),
        ca,
        Some("portal:prelogin-cookie"),
    ));
    assert!(has(&a, &["--usergroup", "portal:prelogin-cookie"]));
    // B21: --usergroup only counts on a URL without path.
    let mut p = gp(None);
    p.portal = "https://vpn.example.com/global-protect".into();
    let a2 = strings(login_args(
        &Target::globalprotect(&p),
        ca,
        Some("portal:prelogin-cookie"),
    ));
    assert_eq!(a2.last().unwrap(), "https://vpn.example.com");
    assert!(has(&a, &["-c", "/dev/fd/4", "-k", "/dev/fd/5"]));

    let f = Target::forti_ssl(&forti(Some("staff")));
    let a = strings(login_args(&f, ca, None));
    assert_eq!(a[1], "--protocol=fortinet");
    assert_eq!(
        a.last().unwrap(),
        "https://fw.example.com:10443/remote/login?realm=staff"
    );
    assert_eq!(
        Target::forti_ssl(&forti(None)).url,
        "https://fw.example.com:10443"
    );
    assert_eq!(
        f.forti_saml_url(Some("staff")),
        "https://fw.example.com:10443/remote/saml/start?realm=staff"
    );
    let mut u = gp(None);
    u.portal = "https://vpn.example.com/global-protect".into();
    assert_eq!(
        Target::globalprotect(&u).url,
        "https://vpn.example.com/global-protect"
    );
}

/// V2 + V6: hook script = own engine-hook, -U nobody, no secret in argv.
#[test]
fn tunnel_argv() {
    let exe = Path::new("/Applications/tunnelkeeper.app/Contents/MacOS/tunnelkeeper");
    let mut g = gp(None);
    g.hip = true;
    g.client_cert = true;
    let t = Target::globalprotect(&g);
    let l = login("RESOLVE='gw1.example.com:198.51.100.7'");
    let a = strings(tunnel_args(&t, &l, &opts(exe)).unwrap());
    assert_eq!(
        &a[..3],
        ["--protocol=gp", "--non-inter", "--cookie-on-stdin"]
    );
    for w in [
        &["--resolve", "gw1.example.com:198.51.100.7"][..],
        &["-i", "tk0", "-U", "nobody"],
        &[
            "--script",
            "'/Applications/tunnelkeeper.app/Contents/MacOS/tunnelkeeper' engine-hook",
        ],
        &["--reconnect-timeout", "900"],
        &[
            "--csd-user",
            "nobody",
            "--csd-wrapper",
            exe.to_str().unwrap(),
        ],
        &["-c", "/dev/fd/4", "-k", "/dev/fd/5"],
    ] {
        assert!(has(&a, w), "{w:?} missing: {a:?}");
    }
    assert_eq!(a.last().unwrap(), "https://gw1.example.com/");
    let cookie = std::str::from_utf8(l.cookie.expose()).unwrap();
    assert!(
        !a.iter()
            .any(|x| x.contains(cookie) || x.contains("authcookie"))
    );
    assert!(!a.iter().any(|x| x == "-v"));

    for bad in ["/tmp/it's/tk", "relative/tk", "/a\nb"] {
        assert_eq!(
            tunnel_args(&t, &l, &opts(Path::new(bad))),
            Err(ArgError::ExePath),
            "{bad:?}"
        );
    }
}

#[test]
fn reconnect_attempt_line() {
    assert!(reconnect_attempt_failed(
        "sleep 10s, remaining timeout 890s"
    ));
    assert!(!reconnect_attempt_failed("sleeping"));
    assert!(!reconnect_attempt_failed("Connected as 10.0.0.2"));
}

#[test]
fn login_output() {
    // openconnect quotes without escaping: a quote inside stays inside.
    let lines = [
        "COOKIE='SVPNCOOKIE=a'b=c'",
        "HOST='fw.example.com'",
        "CONNECT_URL='https://fw.example.com:10443/'",
        &format!("FINGERPRINT='{FP}'"),
        "RESOLVE='fw.example.com:2001:db8::7'",
    ];
    let l = parse_login(lines.iter().copied()).unwrap();
    assert_eq!(l.cookie.expose(), b"SVPNCOOKIE=a'b=c");
    assert_eq!(l.host, "fw.example.com");
    assert_eq!(l.connect_url, "https://fw.example.com:10443/");
    assert_eq!(l.resolved_ip(), Some("2001:db8::7".parse().unwrap()));
    assert_eq!(l.resolve.as_ref().unwrap().0, "fw.example.com");

    // Empty RESOLVE= is printed without newline or quotes.
    assert!(login("RESOLVE=").resolve.is_none());

    let bad = |i: usize, v: &str| -> Result<Login, &'static str> {
        let mut ls = login_lines("RESOLVE=");
        ls[i] = v.to_owned();
        parse_login(ls.iter().map(String::as_str))
    };
    assert_eq!(bad(0, "COOKIE=''").unwrap_err(), "COOKIE");
    assert_eq!(bad(0, "NOTHING=1").unwrap_err(), "COOKIE");
    assert_eq!(bad(1, "HOST='-oProxy'").unwrap_err(), "HOST");
    assert_eq!(
        bad(2, "CONNECT_URL='http://gw/'").unwrap_err(),
        "CONNECT_URL"
    );
    assert_eq!(
        bad(2, "CONNECT_URL='--script=/bin/sh'").unwrap_err(),
        "CONNECT_URL"
    );
    assert_eq!(
        bad(2, "CONNECT_URL='https://gw/ x'").unwrap_err(),
        "CONNECT_URL"
    );
    // B17: colon-less hex is a SHA-1 prefix match; whole-cert sha256 too.
    for fp in [
        "FINGERPRINT='9a2c'",
        "FINGERPRINT='sha256:9a2c'",
        "FINGERPRINT='pin-sha256:short='",
        "FINGERPRINT='pin-sha256:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuF=='",
    ] {
        assert_eq!(bad(3, fp).unwrap_err(), "FINGERPRINT", "{fp}");
    }
    assert_eq!(bad(4, "RESOLVE='gw:not-an-ip'").unwrap_err(), "RESOLVE");
}

#[test]
/// V37: a value that would spill into the next stdin line is refused.
fn answer_line_injection() {
    assert_eq!(stdin_line("hunter2").unwrap().as_str(), "hunter2\n");
    assert_eq!(stdin_line("").unwrap().as_str(), "\n");
    for bad in ["a\nb", "a\rb", "a\0b", "pw\n"] {
        assert!(stdin_line(bad).is_none(), "{bad:?}");
    }
}

#[test]
fn prompt_order() {
    use PromptAction::*;
    let run = |labels: &[&str]| -> Vec<PromptAction> {
        let mut p = Prompts::new(Flavor::Gp);
        labels.iter().map(|l| p.next(l, None)).collect()
    };
    assert_eq!(run(&["Username: "]), [Username]);
    assert_eq!(
        run(&["Username: ", "Challenge: ", "Challenge: "]),
        [Username, Otp, Otp]
    );
    assert_eq!(run(&["Username: ", "Code: "]), [Username, Otp]);
    // Form re-shown after a wrong password.
    assert_eq!(run(&["Username: ", "Username: "]), [Username, Rejected]);
    // Portal-chosen label: the first prompt is the user field whatever it says.
    assert_eq!(run(&["Challenge: ", "Challenge: "]), [Username, Otp]);
    assert_eq!(
        run(&["Login: ", "GATEWAY: [East|West]:", "Challenge: "]),
        [Username, Gateway, Otp]
    );
    assert_eq!(
        run(&["Login: ", "GATEWAY: [East|West]:", "GATEWAY: [East|West]:"]),
        [Username, Gateway, Unclassified]
    );
    // Known gap (section C.engine T25): GP gateway form after a portal
    // challenge asks the password again, read as the form re-shown.
    assert_eq!(
        run(&["Username: ", "Challenge: ", "Password: "]),
        [Username, Otp, Rejected]
    );
    // B22: Forti HTML-form 2FA (label from Gateway HTML) is an OTP round;
    // only the fixed 405 line or the user label means rejected.
    let mut f = Prompts::new(Flavor::Forti);
    assert_eq!(f.next("Username: ", None), Username);
    assert_eq!(
        f.next(
            "credential:",
            Some("Please enter your HTML 2FA code (1 remaining)")
        ),
        Otp
    );
    assert_eq!(f.next("Code: ", None), Otp);
    assert_eq!(
        f.next("Username: ", Some("Invalid credentials; try again.")),
        Rejected
    );
    let mut f = Prompts::new(Flavor::Forti);
    f.next("Username: ", None);
    assert_eq!(
        f.next("Password: ", Some("Invalid credentials; try again.")),
        Rejected
    );
    assert_eq!(f.next("Username: ", None), Rejected);
    assert!(is_gateway_select("GATEWAY: [Only]:Only"));
    assert!(!is_gateway_select("GATEWAY: please"));
}

#[test]
fn gp_gateway_choice() {
    let lines = [
        "2 gateway servers available:",
        "  East (gw-east.example.com) [priority 1]",
        "  West (Main) (gw-west.example.com:4443) [unprioritized]",
        "  junk (x) [priority z]",
    ];
    let entries: Vec<_> = lines.iter().filter_map(|l| gateway_entry(l)).collect();
    assert_eq!(
        entries,
        [
            ("East".to_owned(), "gw-east.example.com".to_owned()),
            (
                "West (Main)".to_owned(),
                "gw-west.example.com:4443".to_owned()
            ),
        ]
    );
    // No pin: the select's first label (openconnect sorts by priority
    // after printing the list), not the INFO order.
    let sel = "GATEWAY: [West (Main)|East]:";
    assert_eq!(
        choose_gateway(&entries, None, sel).as_deref(),
        Some("West (Main)")
    );
    assert_eq!(choose_gateway(&entries, None, "GATEWAY: [a|b|c]:"), None);
    assert_eq!(choose_gateway(&entries, None, "GATEWAY: [West|x]"), None);
    assert_eq!(
        choose_gateway(&entries, Some("GW-WEST.example.com:4443"), sel).as_deref(),
        Some("West (Main)")
    );
    assert_eq!(
        choose_gateway(&entries, Some("https://gw-east.example.com:443"), sel).as_deref(),
        Some("East")
    );
    assert_eq!(
        choose_gateway(&entries, Some("gw-west.example.com"), sel),
        None
    );
    assert_eq!(
        choose_gateway(&entries, Some("other.example.com"), sel),
        None
    );
    assert_eq!(choose_gateway(&[], None, sel), None);
    // One gateway: openconnect picks it itself, line GATEWAY: [East]:East.
    let one = &entries[..1];
    assert_eq!(
        choose_gateway(one, None, "GATEWAY: [East]:East").as_deref(),
        Some("East")
    );
    assert_eq!(
        choose_gateway(
            one,
            Some("gw-west.example.com:4443"),
            "GATEWAY: [East]:East"
        ),
        None
    );
    // Same label twice (case-insensitive): openconnect could pick the other host.
    let twins = vec![
        ("Main".to_owned(), "a.example.com".to_owned()),
        ("MAIN".to_owned(), "b.example.com".to_owned()),
    ];
    assert_eq!(
        choose_gateway(&twins, Some("b.example.com"), "GATEWAY: [Main|MAIN]:"),
        None
    );
}

#[test]
fn saml() {
    assert_eq!(
        saml_required(
            "SAML REDIRECT authentication is required via https://idp.example.com/sso?x=1\n"
        ),
        Some("https://idp.example.com/sso?x=1")
    );
    assert_eq!(
        saml_required("SAML POST authentication is required via javascript:x"),
        None
    );
    assert_eq!(saml_required("Got SAML"), None);

    let (ug, v) = saml_cookie(Flavor::Gp, "prelogin-cookie=abc=", false).unwrap();
    assert_eq!(ug.as_deref(), Some("portal:prelogin-cookie"));
    assert_eq!(v.as_str(), "abc=");
    let (ug, _) = saml_cookie(Flavor::Gp, "portal-userauthcookie=z", true).unwrap();
    assert_eq!(ug.as_deref(), Some("gateway:portal-userauthcookie"));
    // CAS callback (T46): openconnect sends the form field `token`.
    let (ug, v) = saml_cookie(Flavor::Gp, "token=t0k", false).unwrap();
    assert_eq!((ug.as_deref(), v.as_str()), (Some("portal:token"), "t0k"));
    let (ug, _) = saml_cookie(Flavor::Gp, "token=t0k", true).unwrap();
    assert_eq!(ug.as_deref(), Some("gateway:token"));
    let (ug, v) = saml_cookie(Flavor::Forti, "SVPNCOOKIE=q", false).unwrap();
    assert_eq!((ug, v.as_str()), (None, "SVPNCOOKIE=q"));
    for (f, a) in [
        (Flavor::Gp, "SVPNCOOKIE=q"),
        (Flavor::Forti, "prelogin-cookie=q"),
        (Flavor::Gp, "prelogin-cookie="),
        (Flavor::Gp, "prelogin-cookie=a\nb"),
        (Flavor::Gp, "novalue"),
        (Flavor::Forti, "token=q"),
        (Flavor::Gp, "passwd=q"),
    ] {
        assert!(saml_cookie(f, a, false).is_none(), "{a:?}");
    }

    let p = saml_prompt(
        Flavor::Gp,
        "https://idp/".into(),
        "https://vpn.example".into(),
        false,
    );
    assert_eq!(p.gp_stage, Some(GpStage::Portal));
    let g = saml_prompt(Flavor::Gp, "https://idp/".into(), "https://gw".into(), true);
    assert_eq!(g.gp_stage, Some(GpStage::Gateway));
    assert_eq!(p.kind, PromptKind::Saml);
    let names: Vec<_> = p
        .fields
        .iter()
        .map(|f| (f.name.as_str(), f.secret, f.one_time))
        .collect();
    assert_eq!(names, [("username", false, false), ("cookie", true, true)]);
    assert_eq!(p.login_url.as_deref(), Some("https://idp/"));
    assert_eq!(p.saml_server.as_deref(), Some("https://vpn.example"));
    let f = saml_prompt(
        Flavor::Forti,
        "https://x/".into(),
        "https://x".into(),
        false,
    );
    assert_eq!((f.fields.len(), f.gp_stage), (1, None));
}

#[test]
fn prompt_shapes() {
    let p = otp_prompt(Some("Enter the code\x1b[31m sent to ***12"));
    assert_eq!(p.kind, PromptKind::Otp);
    let f = &p.fields[0];
    assert_eq!((f.name.as_str(), f.secret, f.one_time), ("otp", true, true));
    assert_eq!(f.label.as_deref(), Some("Enter the code[31m sent to ***12"));
    assert_eq!(otp_prompt(Some("  ")).fields[0].label, None);
    assert_eq!(
        otp_prompt(Some(&"x".repeat(500))).fields[0]
            .label
            .as_ref()
            .unwrap()
            .len(),
        200
    );
    let c = certificate_prompt();
    assert!(c.fields.iter().all(|f| f.secret && f.blob && !f.one_time));
    let pw = password_prompt();
    assert_eq!(pw.fields[0].name, "username");
    assert!(!pw.fields[0].secret && pw.fields[1].secret);
}

fn report(pairs: &[(&str, &str)]) -> engine_hook::Report {
    pairs
        .iter()
        .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
        .collect()
}

fn configured(e: HookEvent) -> (Pushed, usize) {
    match e {
        HookEvent::Configured { pushed, excluded } => (pushed, excluded),
        other => panic!("{other:?}"),
    }
}

fn nets(list: &[&str]) -> Vec<ipnet::IpNet> {
    list.iter().map(|s| s.parse().unwrap()).collect()
}

#[test]
fn hook_split_tunnel() {
    let l = login("RESOLVE='gw1.example.com:198.51.100.7'");
    let r = report(&[
        ("reason", "connect"),
        ("TUNDEV", "tk0"),
        ("VPNGATEWAY", "203.0.113.9"),
        ("INTERNAL_IP4_ADDRESS", "10.8.0.5"),
        ("INTERNAL_IP4_NETMASKLEN", "32"),
        ("INTERNAL_IP4_DNS", "10.8.0.53 10.8.0.54"),
        ("CISCO_SPLIT_INC", "2"),
        ("CISCO_SPLIT_INC_0_ADDR", "10.1.0.0"),
        ("CISCO_SPLIT_INC_0_MASKLEN", "16"),
        ("CISCO_SPLIT_INC_1_ADDR", "10.2.3.4"),
        ("CISCO_SPLIT_INC_1_MASKLEN", "24"),
        ("CISCO_SPLIT_EXC", "1"),
        ("CISCO_SPLIT_EXC_0_ADDR", "10.1.9.0"),
        ("CISCO_SPLIT_DNS", "corp.example,Lab.Example."),
        ("CISCO_DEF_DOMAIN", "corp.example ads.example"),
    ]);
    let (p, excluded) = configured(hook_event(&r, "tk0", &l).unwrap());
    assert_eq!(p.addresses, nets(&["10.8.0.5/32"]));
    assert_eq!(p.routes, nets(&["10.1.0.0/16", "10.2.3.0/24"]));
    assert_eq!(
        p.dns_servers,
        [
            "10.8.0.53".parse::<IpAddr>().unwrap(),
            "10.8.0.54".parse().unwrap()
        ]
    );
    assert_eq!(
        p.dns_domains,
        ["corp.example", "lab.example", "ads.example"]
    );
    assert_eq!(p.gateway.as_deref(), Some("gw1.example.com"));
    // RESOLVE wins over VPNGATEWAY.
    assert_eq!(p.gateway_addr, Some("198.51.100.7".parse().unwrap()));
    assert_eq!(p.selectors, None);
    assert_eq!(excluded, 1);
}

#[test]
fn hook_default_routes() {
    let l = login("RESOLVE=");
    let r = report(&[
        ("reason", "reconnect"),
        ("VPNGATEWAY", "203.0.113.9"),
        ("INTERNAL_IP4_ADDRESS", "10.8.0.5"),
        ("INTERNAL_IP6_ADDRESS", "fd00::5"),
        ("INTERNAL_IP6_NETMASK", "fd00::5/64"),
        ("INTERNAL_IP6_DNS", "fd00::53"),
    ]);
    let (p, _) = configured(hook_event(&r, "utun4", &l).unwrap());
    assert_eq!(p.addresses, nets(&["10.8.0.5/32", "fd00::5/64"]));
    assert_eq!(p.routes, nets(&["0.0.0.0/0", "::/0"]));
    assert_eq!(p.gateway_addr, Some("203.0.113.9".parse().unwrap()));

    // IPv4 split list, IPv6 address with no IPv6 list: stays split (a
    // default route would make it Full), unlike vpnc-script.
    let mut r2 = r.clone();
    r2.insert("CISCO_SPLIT_INC".into(), "1".into());
    r2.insert("CISCO_SPLIT_INC_0_ADDR".into(), "10.1.0.0".into());
    r2.insert("CISCO_SPLIT_INC_0_MASKLEN".into(), "16".into());
    let (p, _) = configured(hook_event(&r2, "utun4", &l).unwrap());
    assert_eq!(p.routes, nets(&["10.1.0.0/16"]));

    r2.insert("CISCO_IPV6_SPLIT_INC".into(), "1".into());
    r2.insert("CISCO_IPV6_SPLIT_INC_0_ADDR".into(), "fd00:1::".into());
    r2.insert("CISCO_IPV6_SPLIT_INC_0_MASKLEN".into(), "48".into());
    let (p, _) = configured(hook_event(&r2, "utun4", &l).unwrap());
    assert_eq!(p.routes, nets(&["10.1.0.0/16", "fd00:1::/48"]));

    // IPv6 only: no IPv4 default.
    let r3 = report(&[("reason", "connect"), ("INTERNAL_IP6_ADDRESS", "fd00::5")]);
    let (p, _) = configured(hook_event(&r3, "tk0", &l).unwrap());
    assert_eq!(p.addresses, nets(&["fd00::5/128"]));
    assert_eq!(p.routes, nets(&["::/0"]));
}

#[test]
fn hook_reasons_and_rejects() {
    let l = login("RESOLVE=");
    let ok = |reason: &str| hook_event(&report(&[("reason", reason)]), "tk0", &l);
    assert_eq!(ok("attempt-reconnect"), Ok(HookEvent::Reconnecting));
    assert_eq!(ok("pre-init"), Ok(HookEvent::Ignore));
    assert_eq!(ok("disconnect"), Ok(HookEvent::Ignore));
    assert!(ok("reconnect-now").is_err());
    assert!(hook_event(&report(&[]), "tk0", &l).is_err());
    // No address.
    assert!(ok("connect").is_err());
    let base = [("reason", "connect"), ("INTERNAL_IP4_ADDRESS", "10.8.0.5")];
    let with = |extra: &[(&str, &str)]| {
        let mut r = report(&base);
        r.extend(report(extra));
        hook_event(&r, "tk0", &l)
    };
    assert!(with(&[]).is_ok());
    for bad in [
        &[("TUNDEV", "tk1")][..],
        &[("INTERNAL_IP4_NETMASKLEN", "33")],
        &[("INTERNAL_IP4_DNS", "10.0.0.1 nope")],
        &[("CISCO_SPLIT_INC", "1")],
        &[("CISCO_SPLIT_INC", "99999999")],
        &[
            ("CISCO_SPLIT_INC", "1"),
            ("CISCO_SPLIT_INC_0_ADDR", "fd00::"),
            ("CISCO_SPLIT_INC_0_MASKLEN", "8"),
        ],
    ] {
        assert!(with(bad).is_err(), "{bad:?}");
    }
}

/// V3/V4: only transport-class output reconnects; unknown exit = crash (V34).
#[test]
fn classification() {
    let class = |phase: Phase, lines: &[&str], rejected: bool, code: Option<i32>| {
        let mut c = Classifier::default();
        for l in lines {
            c.line(l);
        }
        if rejected {
            c.rejected();
        }
        c.exit(phase, code)
    };
    use FailureClass::*;
    use Phase::*;
    assert_eq!(
        class(Login, &["Failed to complete authentication"], true, Some(1)),
        Some(Auth)
    );
    assert_eq!(
        class(
            Login,
            &["getaddrinfo failed for host 'vpn': Name or service not known"],
            false,
            Some(1)
        ),
        Some(Transport)
    );
    assert_eq!(
        class(
            Login,
            &["Failed to open HTTPS connection to vpn.example.com"],
            false,
            Some(1)
        ),
        Some(Transport)
    );
    // A pin mismatch is never retried, even with transport noise around it.
    assert_eq!(
        class(
            Login,
            &[
                "Failed to connect to host x",
                "Server certificate verify failed: signer not found",
                "Certificate from VPN server \"vpn.example.com\" failed verification."
            ],
            false,
            Some(1)
        ),
        Some(Unclassified)
    );
    // B27: what openconnect 9.21 prints when --servercert matches nothing
    // (main.c:2613), as seen in L1 servercert_pin_spki.
    assert_eq!(
        class(
            Login,
            &[
                "Server certificate verify failed: self-signed certificate",
                "None of the 1 fingerprint(s) specified via --servercert match server's certificate: pin-sha256:4eBp2UrZ6f7lVih7vGpnIeyx5wA5NlJB/CM5XZJmkZg=",
                "SSL connection failure",
                "Failed to open HTTPS connection to 10.231.0.1",
                "Failed to complete authentication"
            ],
            false,
            Some(1)
        ),
        Some(Unclassified)
    );
    // B21: the CA check line comes on every pinned connect; the pin decides.
    assert_eq!(
        class(
            Tunnel,
            &[
                "Server certificate verify failed: unable to get local issuer certificate",
                "Connected to HTTPS on 127.0.0.1 with ciphersuite TLSv1.3-TLS_AES_256_GCM_SHA384",
                "Cookie was rejected by server; exiting."
            ],
            false,
            Some(2)
        ),
        Some(Transport)
    );
    assert_eq!(
        class(
            Tunnel,
            &["Cookie was rejected by server; exiting."],
            false,
            Some(2)
        ),
        Some(Transport)
    );
    assert_eq!(class(Tunnel, &[], false, Some(2)), Some(Transport));
    assert_eq!(
        class(
            Tunnel,
            &["Session terminated by server; exiting."],
            false,
            Some(1)
        ),
        Some(Transport)
    );
    assert_eq!(
        class(Tunnel, &["HIP check or report failed"], false, Some(1)),
        Some(Unclassified)
    );
    assert_eq!(
        class(Tunnel, &["Set up tun device failed"], false, Some(1)),
        Some(Unclassified)
    );
    // SAML POST: a data: URL no Client may open (V32).
    assert_eq!(
        class(
            Login,
            &["SAML POST authentication is required via data:text/html;base64,PGh0bWw+"],
            false,
            Some(1)
        ),
        Some(UnsupportedInput)
    );
    assert_eq!(
        class(
            Login,
            &["SAML REDIRECT authentication is required via https://idp/x"],
            false,
            Some(1)
        ),
        None
    );
    // Per-address INFO line, also printed when a later address works.
    assert_eq!(
        class(
            Tunnel,
            &["Failed to connect to 192.0.2.1:443: refused"],
            false,
            Some(1)
        ),
        None
    );
    assert_eq!(
        class(Tunnel, &["Connected as 10.8.0.5"], false, Some(1)),
        None
    );
    assert_eq!(class(Login, &[], false, None), None);
    // A rejected form is the login's business; the tunnel never sees one.
    assert_eq!(class(Tunnel, &[], true, Some(1)), None);
}

/// V6: secrets and cookie values never reach a log line.
#[test]
fn redactor() {
    let secrets = ["hunter2", ""];
    assert_eq!(
        redact("COOKIE='authcookie=1'", &secrets),
        "COOKIE=<redacted>"
    );
    assert_eq!(redact("pw hunter2 here", &secrets), "pw <redacted> here");
    assert_eq!(
        redact("Set-Cookie: SVPNCOOKIE=abc123; path=/", &secrets),
        "Set-Cookie: SVPNCOOKIE=<redacted>; path=/"
    );
    assert_eq!(
        redact("POST user=bob&authcookie=f00d&portal=GP", &secrets),
        "POST user=bob&authcookie=<redacted>&portal=GP"
    );
    assert_eq!(
        redact(
            "<portal-userauthcookie>s3cr3t</portal-userauthcookie>",
            &secrets
        ),
        "<portal-userauthcookie><redacted></portal-userauthcookie>"
    );
    assert_eq!(
        redact("portal-prelogonuserauthcookie: zz", &secrets),
        "portal-prelogonuserauthcookie: <redacted>"
    );
    assert_eq!(
        redact("prelogin-cookie=P", &secrets),
        "prelogin-cookie=<redacted>"
    );
    assert_eq!(redact("no secrets", &secrets), "no secrets");
    assert!(matches!(redact("no secrets", &secrets), Cow::Borrowed(_)));
}
