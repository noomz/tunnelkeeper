//! T15: Profile TOML schema and validation, L0. Tests named per §V:
//! V15 `profile_validation_rejects`; V16 part `ipsec_proposals_kept_exact`
//! (the VICI-fake test `ipsec_exact_proposals` is T23's).
#![forbid(unsafe_code)]

use tunnelkeeper_profile::{
    Fragmentation, Ike, IkeMode, Invalid, Ipv6Leak, Profile, Protocol, Settings, validate,
    validate_name,
};

const CA: &str = "<ca>\n-----BEGIN CERTIFICATE-----\nMIIBfake\n-----END CERTIFICATE-----\n</ca>";
const TLS_KEY: &str =
    "-----BEGIN OpenVPN Static key V1-----\n00ff\n-----END OpenVPN Static key V1-----";

fn ok(toml: &str) -> Profile {
    validate(toml).unwrap_or_else(|errs| panic!("expected valid, got {errs:#?}\n{toml}"))
}

fn errs(toml: &str) -> Vec<Invalid> {
    match validate(toml) {
        Ok(p) => panic!("expected invalid, got {p:#?}\n{toml}"),
        Err(errs) => errs,
    }
}

/// Exactly one error at `path` whose message holds `needle`.
fn has(errs: &[Invalid], path: &str, needle: &str) {
    let hits: Vec<_> = errs.iter().filter(|e| e.path == path).collect();
    assert!(
        hits.len() == 1 && hits[0].msg.contains(needle),
        "want one error at {path} containing {needle:?}, got {errs:#?}"
    );
}

fn ipsec_toml(extra: &str) -> String {
    format!(
        r#"version = 1
protocol = "ipsec"
gateway = "vpn.example.com"
{extra}
[ipsec]
ike = "v1"
mode = "aggressive"
auth = "psk+xauth"
ike_proposals = ["aes256-aes192-sha384-modp3072"]
esp_proposals = ["aes192-sha384-modp3072"]
"#
    )
}

fn openvpn_toml(config: &str) -> String {
    format!("version = 1\nprotocol = \"openvpn\"\n[openvpn]\nconfig = '''\n{config}\n'''\n")
}

#[test]
fn profile_validation_rejects() {
    // V15: no secret, no username, no file path, no raw Engine option,
    // unknown key → invalid.
    let e = errs(&ipsec_toml(
        "username = \"alice\"\npassword = \"pw\"\nca_file = \"/etc/ca.pem\"\nextra_args = [\"--foo\"]\ncolour = \"red\"",
    ));
    has(&e, "username", "username lives in the user's keychain");
    has(&e, "password", "secrets live in the user's keychain");
    has(&e, "ca_file", "no file paths");
    has(&e, "extra_args", "no raw Engine options");
    has(&e, "colour", "unknown key");
    assert_eq!(e.len(), 5, "{e:#?}");

    let e = errs(&ipsec_toml("").replace(
        "[ipsec]",
        "[ipsec]\npsk = \"s3cret\"\nleftupdown = \"/bin/sh\"",
    ));
    has(&e, "ipsec.psk", "secrets");
    has(&e, "ipsec.leftupdown", "unknown key");
    assert_eq!(e.len(), 2, "{e:#?}");

    // `.ovpn` directives outside the allowlist: each refused line listed,
    // none dropped. Line numbers are within `config`.
    let config = [
        "client",                      // 1
        "remote vpn.example.com 1194", // 2
        "up /bin/sh",                  // 3 script
        "ca /etc/ca.pem",              // 4 file form
        "auth-user-pass /etc/creds",   // 5 file
        "setenv opt up x",             // 6
        "ignore-unknown-option up",    // 7
        "route 10.0.0.0 255.0.0.0",    // 8 Daemon-owned
        "plugin x.so",                 // 9
        "verb 3",                      // 10
        "tls-cipher a/b",              // 11 path-like arg
        "<key>",                       // 12 secret block
        "-----BEGIN PRIVATE KEY-----",
        "</key>",
        "<tls-crypt-v2>", // 15
        "x",
        "</tls-crypt-v2>",
        "<connection>", // 18
        "remote other.example.com",
        "</connection>",
        "dev tap",    // 21
        "frobnicate", // 22 unknown
    ]
    .join("\n");
    let e = errs(&openvpn_toml(&config));
    let at = |n: u32| format!("openvpn.config:{n}");
    has(&e, &at(3), "runs a program as root");
    has(&e, &at(4), "inline block");
    has(&e, &at(5), "takes no file");
    has(&e, &at(6), "setenv opt");
    has(&e, &at(7), "skip unknown directives");
    has(&e, &at(8), "`routes`");
    has(&e, &at(9), "loads code as root");
    has(&e, &at(11), "file path");
    has(&e, &at(12), "keychain secrets");
    has(&e, &at(15), "per-client key");
    has(&e, &at(18), "<connection>");
    has(&e, &at(21), "`tap` not allowed");
    has(&e, &at(22), "not in the directive allowlist");
    assert_eq!(e.len(), 13, "{e:#?}");

    // A block must end where openvpn ends it (a line starting with the
    // close tag), or directives hide inside what we take for PEM.
    let escape = [
        "setenv FORWARD_COMPATIBLE 1",
        "remote h",
        "<ca>",
        "-----BEGIN CERTIFICATE-----",
        "</ca>x", // 5
        "up /bin/sh",
        "script-security 2",
        "</ca>", // 8
    ]
    .join("\n");
    let e = errs(&openvpn_toml(&escape));
    has(&e, &at(5), "text after `</ca>`");
    has(&e, &at(6), "runs a program as root");
    has(&e, &at(7), "scripts are never allowed");
    has(&e, &at(8), "closes no block");
    assert_eq!(e.len(), 4, "{e:#?}");
    let e = errs(&openvpn_toml(
        "remote h\n<ca>\n-----BEGIN CERTIFICATE-----\nx</ca>\nup x\n</ca>",
    ));
    has(&e, &at(4), "`<` inside `<ca>`");
    assert_eq!(e.len(), 1, "{e:#?}");

    // openvpn splits long lines: the tail would be a fresh, unchecked line.
    // Access Server comments name the user (V15: no username).
    let e = errs(&openvpn_toml(
        "remote h\n# OVPN_ACCESS_SERVER_USERNAME=alice\n# OVPN_ACCESS_SERVER_PROFILE=alice@vpn.example.com\n# OVPN_ACCESS_SERVER_AUTOLOGIN=1",
    ));
    has(&e, &at(2), "names a user");
    has(&e, &at(3), "names a user");
    assert_eq!(e.len(), 2, "{e:#?}");

    let long = format!("remote h\nsetenv X {}up", "a".repeat(250));
    let e = errs(&openvpn_toml(&long));
    has(&e, &at(2), "longer than 255 bytes");
}

#[test]
fn ipsec_proposals_kept_exact() {
    // V16, Profile side: order and duplicates survive; nothing appended.
    let toml = ipsec_toml("").replace(
        r#"esp_proposals = ["aes192-sha384-modp3072"]"#,
        r#"esp_proposals = ["aes192-sha384-modp3072", "aes256-sha512-modp3072", "aes192-sha384-modp3072"]"#,
    );
    let Settings::Ipsec(s) = ok(&toml).settings else {
        panic!("not ipsec")
    };
    assert_eq!(s.ike_proposals, ["aes256-aes192-sha384-modp3072"]);
    assert_eq!(
        s.esp_proposals,
        [
            "aes192-sha384-modp3072",
            "aes256-sha512-modp3072",
            "aes192-sha384-modp3072"
        ]
    );
}

#[test]
fn ipsec_anchor_case_and_rules() {
    let p = ok(&ipsec_toml(
        "routes = [\"10.77.0.0/16\"]\nexclude = [\"10.77.9.0/24\"]\ndns_servers = [\"10.77.0.53\"]\ndns_domains = [\"Corp.Example\"]\nipv6_leak = \"allow\"\nautoconnect = true",
    ));
    assert_eq!(p.protocol(), Protocol::Ipsec);
    assert_eq!(p.gateways(), ["vpn.example.com"]);
    assert_eq!(p.routes.as_ref().unwrap()[0].to_string(), "10.77.0.0/16");
    assert_eq!(p.exclude[0].to_string(), "10.77.9.0/24");
    assert_eq!(p.dns_domains, ["corp.example"]);
    assert_eq!(p.ipv6_leak, Ipv6Leak::Allow);
    assert!(p.autoconnect);
    let Settings::Ipsec(s) = &p.settings else {
        panic!()
    };
    assert_eq!(s.ike, Ike::V1(IkeMode::Aggressive));
    assert_eq!(
        (s.local_id.as_deref(), s.remote_id.as_deref()),
        (None, None)
    );

    // Defaults.
    let p = ok(&ipsec_toml(""));
    assert_eq!(
        (p.ipv6_leak, p.autoconnect, p.routes.is_none()),
        (Ipv6Leak::Block, false, true)
    );

    // IKEv2 psk+eap with optional keys.
    let v2 = ipsec_toml("")
        .replace("ike = \"v1\"\nmode = \"aggressive\"\nauth = \"psk+xauth\"", "ike = \"v2\"\nauth = \"psk+eap\"\nlocal_id = \"@client.example\"\nremote_id = \"vpn.example.com\"\ndpd_s = 30\nike_lifetime_s = 28800\nesp_lifetime_s = 43200");
    let Settings::Ipsec(s) = ok(&v2).settings else {
        panic!()
    };
    assert_eq!(
        (s.ike, s.dpd_s, s.esp_lifetime_s),
        (Ike::V2, Some(30), Some(43200))
    );

    // Wrong combos, weak algorithm, missing gateway, bad timers: all listed.
    let bad = ipsec_toml("")
        .replace("gateway = \"vpn.example.com\"\n", "")
        .replace("auth = \"psk+xauth\"", "auth = \"psk+eap\"\ndpd_s = 0")
        .replace(
            r#"["aes192-sha384-modp3072"]"#,
            r#"["3des-sha1-modp1024", "aes192-sha384-modp3072!"]"#,
        );
    let e = errs(&bad);
    has(&e, "gateway", "required");
    has(&e, "ipsec.auth", "psk+xauth");
    has(&e, "ipsec.dpd_s", "from 1 to 3600");
    has(&e, "ipsec.esp_proposals[0]", "weak");
    has(&e, "ipsec.esp_proposals[1]", "V16");
    assert_eq!(e.len(), 5, "{e:#?}");

    let e = errs(
        &ipsec_toml("")
            .replace("mode = \"aggressive\"\n", "")
            .replace(
                "esp_proposals = [\"aes192-sha384-modp3072\"]",
                "esp_proposals = []",
            ),
    );
    has(&e, "ipsec.mode", "required for ike = \"v1\"");
    has(&e, "ipsec.esp_proposals", "at least one");
    let e =
        errs(&ipsec_toml("").replace("ike_proposals = [\"aes256-aes192-sha384-modp3072\"]\n", ""));
    has(&e, "ipsec.ike_proposals", "required");
}

#[test]
fn common_keys() {
    let e = errs(&ipsec_toml(
        "routes = [\"10.0.0.1/8\", \"10.0.0.0\"]\ndns_servers = [\"dns.example\"]\ndns_domains = [\"bad domain\"]\nipv6_leak = \"maybe\"\nautoconnect = \"yes\"",
    ));
    has(&e, "routes[0]", "did you mean `10.0.0.0/8`");
    has(&e, "routes[1]", "not a CIDR");
    has(&e, "dns_servers[0]", "not an IP address");
    has(&e, "dns_domains[0]", "not a domain");
    has(&e, "ipv6_leak", "\"block\" or \"allow\"");
    has(&e, "autoconnect", "true or false");
    assert_eq!(e.len(), 6, "{e:#?}");

    let e = errs(&ipsec_toml("").replace("version = 1", "version = 2"));
    has(&e, "version", "unsupported version 2");
    let e = errs(&ipsec_toml("").replace("version = 1\n", ""));
    has(&e, "version", "required");

    // Parse errors carry the line.
    let e = errs("version = 1\nprotocol = \"ipsec\"\ngateway = = 1\n");
    assert_eq!(e.len(), 1);
    assert_eq!(e[0].path, "line 3", "{e:#?}");
}

#[test]
fn protocol_and_tables() {
    let e = errs(&ipsec_toml("").replace("protocol = \"ipsec\"", "protocol = \"openvpn\""));
    has(&e, "ipsec", "exactly one protocol table");
    has(&e, "protocol", "needs a [openvpn] table");
    has(&e, "gateway", "only for ipsec");

    let two = format!("{}\n[forti_ssl]\ngateway = \"x.example\"\n", ipsec_toml(""));
    let e = errs(&two);
    has(&e, "forti_ssl", "exactly one protocol table");
    assert_eq!(e.len(), 1, "{e:#?}");

    let e = errs("version = 1\nprotocol = \"ipsec\"\ngateway = \"h\"\n");
    has(&e, "protocol", "no protocol table");
    let e = errs("version = 1\nprotocol = \"wireguard\"\n[openvpn]\nconfig = \"remote h\"\n");
    has(&e, "protocol", "unknown protocol");
    let e = errs("version = 1\nprotocol = \"openvpn\"\nopenvpn = \"remote h\"\n");
    has(&e, "openvpn", "expected a table");
}

/// Community `client.ovpn` (sample-config style) with the per-user and
/// Daemon-owned lines an import moves elsewhere.
fn community(with_moved: bool) -> String {
    let moved = if with_moved {
        "redirect-gateway def1\nroute 10.8.0.0 255.255.0.0\ndhcp-option DNS 10.8.0.1\n<cert>\n-----BEGIN CERTIFICATE-----\nx\n-----END CERTIFICATE-----\n</cert>\n<key>\n-----BEGIN PRIVATE KEY-----\nx\n-----END PRIVATE KEY-----\n</key>\n"
    } else {
        ""
    };
    format!(
        "client\ndev tun\nproto udp\nremote my-server-1 1194\n;remote my-server-2 1194\nresolv-retry infinite\nnobind\npersist-key\npersist-tun\nremote-cert-tls server\ncipher AES-256-CBC\ndata-ciphers AES-256-GCM:AES-128-GCM:CHACHA20-POLY1305\nverb 3\n{moved}{CA}\nkey-direction 1\n<tls-auth>\n{TLS_KEY}\n</tls-auth>"
    )
}

/// Access Server user-locked profile.
fn access_server(with_moved: bool) -> String {
    let moved = if with_moved {
        "<cert>\n-----BEGIN CERTIFICATE-----\nx\n-----END CERTIFICATE-----\n</cert>\n<key>\n-----BEGIN PRIVATE KEY-----\nx\n-----END PRIVATE KEY-----\n</key>\n"
    } else {
        ""
    };
    format!(
        "# Automatically generated OpenVPN client config file\nsetenv FORWARD_COMPATIBLE 1\nclient\nserver-poll-timeout 4\nnobind\nremote vpn.example.com 1194 udp\nremote vpn.example.com 1194 udp\nremote vpn.example.com 443 tcp\nremote vpn.example.com 1194 udp\ndev tun\ndev-type tun\nremote-cert-tls server\ntls-version-min 1.2\nreneg-sec 604800\ntun-mtu 1420\nauth-user-pass\nverb 3\npush-peer-info\nsetenv PUSH_PEER_INFO\n{CA}\n{moved}<tls-crypt>\n{TLS_KEY}\n</tls-crypt>"
    )
}

#[test]
fn ovpn_fixtures() {
    let p = ok(&openvpn_toml(&community(false)));
    assert_eq!(p.gateways(), ["my-server-1"]);
    let Settings::Openvpn(s) = &p.settings else {
        panic!()
    };
    assert_eq!(s.remotes.len(), 1);
    assert_eq!(
        (s.remotes[0].port, s.remotes[0].proto.as_deref()),
        (Some(1194), None)
    );
    assert_eq!(
        s.config,
        format!("{}\n", community(false)),
        "config kept verbatim"
    );

    let p = ok(&openvpn_toml(&access_server(false)));
    assert_eq!(p.gateways(), ["vpn.example.com"]);
    let Settings::Openvpn(s) = &p.settings else {
        panic!()
    };
    assert_eq!(s.remotes.len(), 4);
    assert_eq!(s.remotes[2].proto.as_deref(), Some("tcp"));

    // Unedited imports: only the moved lines are refused.
    let e = errs(&openvpn_toml(&community(true)));
    let msgs: Vec<_> = e.iter().map(|e| e.msg.as_str()).collect();
    assert_eq!(e.len(), 5, "{e:#?}");
    assert!(
        msgs.iter().filter(|m| m.contains("keychain")).count() == 2,
        "{msgs:?}"
    );
    assert!(msgs.iter().any(|m| m.contains("`redirect-gateway`")));
    assert!(msgs.iter().any(|m| m.contains("`dhcp-option`")));
    assert_eq!(errs(&openvpn_toml(&access_server(true))).len(), 2);
}

#[test]
fn ovpn_structure() {
    let e = errs(&openvpn_toml("client\nverb 3"));
    has(&e, "openvpn.config", "no `remote` line");
    let e = errs(&openvpn_toml(
        "remote h\n<ca>\nnot a cert\n</ca>\n<tls-auth>\nx",
    ));
    has(&e, "openvpn.config:2", "no `-----BEGIN CERTIFICATE-----`");
    has(&e, "openvpn.config:5", "never closed");
    let e = errs(&openvpn_toml(
        "remote h\n</ca>\nremote bad_host\nremote h 0\nremote h 1 sctp\nverb 3 4",
    ));
    has(&e, "openvpn.config:2", "closes no block");
    has(&e, "openvpn.config:3", "not an IP address or host name");
    has(&e, "openvpn.config:4", "port");
    has(&e, "openvpn.config:5", "`sctp` not allowed");
    has(&e, "openvpn.config:6", "takes 1 argument");
    // TOML escape for BEL (U+0007), split so no source line spells it whole.
    let e = errs(concat!(
        "version = 1\nprotocol = \"openvpn\"\n[openvpn]\nconfig = \"remote h",
        "\\",
        "u0007\"\n"
    ));
    has(&e, "openvpn.config:1", "control character");
    let e = errs(&openvpn_toml("remote h\nverb 3 é"));
    has(&e, "openvpn.config:2", "non-ASCII");
}

#[test]
fn globalprotect_and_forti_ssl() {
    let pin = "ab".repeat(32);
    let gp = ok(&format!(
        "version = 1\nprotocol = \"globalprotect\"\n[globalprotect]\nportal = \"https://portal.example.com/global-protect\"\ngateway = \"gw1.example.com\"\nhip = true\nserver_cert_sha256 = \"{pin}\"\n"
    ));
    assert_eq!(gp.gateways(), ["portal.example.com", "gw1.example.com"]);
    let Settings::Globalprotect(s) = &gp.settings else {
        panic!()
    };
    assert!(s.hip);
    let gp = ok(
        "version = 1\nprotocol = \"globalprotect\"\n[globalprotect]\nportal = \"portal.example.com\"\n",
    );
    let Settings::Globalprotect(s) = &gp.settings else {
        panic!()
    };
    assert_eq!((s.hip, s.gateway.as_deref()), (false, None));

    let forti = ok(
        "version = 1\nprotocol = \"forti_ssl\"\n[forti_ssl]\ngateway = \"vpn.example.com:10443\"\nrealm = \"staff\"\n",
    );
    assert_eq!(forti.gateways(), ["vpn.example.com"]);

    let e = errs(
        "version = 1\nprotocol = \"forti_ssl\"\n[forti_ssl]\ngateway = \"http://vpn.example.com\"\nrealm = \"a/b\"\nserver_cert_sha256 = \"abc\"\nca = \"/etc/ca.pem\"\n",
    );
    has(&e, "forti_ssl.gateway", "only https://");
    has(&e, "forti_ssl.realm", "1 to 64");
    has(&e, "forti_ssl.server_cert_sha256", "64 hex");
    has(&e, "forti_ssl.ca", "unknown key");
    assert_eq!(e.len(), 4, "{e:#?}");
    let e = errs("version = 1\nprotocol = \"globalprotect\"\n[globalprotect]\nhip = 1\n");
    has(&e, "globalprotect.portal", "required");
    has(&e, "globalprotect.hip", "true or false");
}

#[test]
fn names() {
    for name in ["refgw", "office-2", "a"] {
        assert_eq!(validate_name(name), Ok(()), "{name}");
    }
    for name in [
        "",
        "-x",
        "x-",
        "Upper",
        "a_b",
        "a.b",
        "../x",
        &"a".repeat(65),
    ] {
        assert!(validate_name(name).is_err(), "{name}");
    }
}

/// T25: GP `client_cert`, Forti `client_cert` + `saml` are optional bools
/// (default false); `saml` exists only for Forti SSL.
#[test]
fn openconnect_flags() {
    let gp = |extra: &str| {
        format!(
            "version = 1\nprotocol = \"globalprotect\"\n[globalprotect]\nportal = \"portal.example.com\"\n{extra}"
        )
    };
    let forti = |extra: &str| {
        format!(
            "version = 1\nprotocol = \"forti_ssl\"\n[forti_ssl]\ngateway = \"vpn.example.com\"\n{extra}"
        )
    };
    let gp_cert = |t: &str| match ok(t).settings {
        Settings::Globalprotect(s) => s.client_cert,
        _ => unreachable!(),
    };
    let forti_flags = |t: &str| match ok(t).settings {
        Settings::FortiSsl(s) => (s.client_cert, s.saml),
        _ => unreachable!(),
    };
    assert!(!gp_cert(&gp("")));
    assert!(gp_cert(&gp("client_cert = true\n")));
    assert_eq!(forti_flags(&forti("")), (false, false));
    assert_eq!(
        forti_flags(&forti("client_cert = true\nsaml = true\n")),
        (true, true)
    );
    has(
        &errs(&gp("client_cert = 1\n")),
        "globalprotect.client_cert",
        "true or false",
    );
    has(
        &errs(&gp("saml = true\n")),
        "globalprotect.saml",
        "unknown key",
    );
    let e = errs(&forti("client_cert = \"yes\"\nsaml = \"no\"\n"));
    has(&e, "forti_ssl.client_cert", "true or false");
    has(&e, "forti_ssl.saml", "true or false");
    assert_eq!(e.len(), 2, "{e:#?}");

    // T46: browser SAML only on top of SAML; GP has no such key (its prelogin says).
    let browser = |t: &str| match ok(t).settings {
        Settings::FortiSsl(s) => s.saml_browser,
        _ => unreachable!(),
    };
    assert!(!browser(&forti(
        "saml = true
"
    )));
    assert!(browser(&forti(
        "saml = true
saml_browser = true
"
    )));
    has(
        &errs(&forti(
            "saml_browser = true
",
        )),
        "forti_ssl.saml_browser",
        "needs saml = true",
    );
    has(
        &errs(&gp("saml_browser = true
")),
        "globalprotect.saml_browser",
        "unknown key",
    );
}

/// T24: `client_cert` is an optional bool (default false); the cert and
/// key themselves never sit in the Profile (V15).
#[test]
fn ovpn_client_cert_flag() {
    let flag = |p: &Profile| match &p.settings {
        Settings::Openvpn(s) => s.client_cert,
        _ => unreachable!(),
    };
    let base = "client\nremote vpn.example.com";
    assert!(!flag(&ok(&openvpn_toml(base))));
    let with = openvpn_toml(base).replace("[openvpn]\n", "[openvpn]\nclient_cert = true\n");
    assert!(flag(&ok(&with)));
    let bad = openvpn_toml(base).replace("[openvpn]\n", "[openvpn]\nclient_cert = \"yes\"\n");
    has(&errs(&bad), "openvpn.client_cert", "true or false");
}

/// V42 part: `[ipsec] fragmentation` = strongSwan's values, `force` IKEv1
/// only; unset stays unset, the default follows the IKE version (T57).
#[test]
fn ipsec_fragmentation_values() {
    let with = |v: &str| {
        ipsec_toml("").replace(
            "auth = \"psk+xauth\"",
            &format!("auth = \"psk+xauth\"\nfragmentation = \"{v}\""),
        )
    };
    let ipsec = |p: Profile| match p.settings {
        Settings::Ipsec(s) => s,
        _ => panic!(),
    };
    for (v, want) in [
        ("yes", Fragmentation::Yes),
        ("accept", Fragmentation::Accept),
        ("force", Fragmentation::Force),
        ("no", Fragmentation::No),
    ] {
        assert_eq!(ipsec(ok(&with(v))).fragmentation, Some(want), "{v}");
    }
    let unset = ipsec(ok(&ipsec_toml("")));
    assert_eq!(unset.fragmentation, None);
    assert_eq!(
        unset.fragmentation_or_default(),
        Fragmentation::No,
        "v1 default"
    );

    has(&errs(&with("on")), "ipsec.fragmentation", "expected");
    let v2 = |v: &str| {
        with(v).replace(
            "ike = \"v1\"\nmode = \"aggressive\"\nauth = \"psk+xauth\"",
            "ike = \"v2\"\nauth = \"psk+eap\"",
        )
    };
    has(&errs(&v2("force")), "ipsec.fragmentation", "v1");
    let s = ipsec(ok(&v2("accept")));
    assert_eq!(s.fragmentation_or_default(), Fragmentation::Accept);
    let s = ipsec(ok(&ipsec_toml("").replace(
        "ike = \"v1\"\nmode = \"aggressive\"\nauth = \"psk+xauth\"",
        "ike = \"v2\"\nauth = \"psk+eap\"",
    )));
    assert_eq!(
        s.fragmentation_or_default(),
        Fragmentation::Yes,
        "v2 default"
    );
}
