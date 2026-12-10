//! L0 tests for `tunnelkeeper-import` (§C.profile T17, V15). Fixtures are
//! synthetic: documentation addresses and example.com names only.
#![forbid(unsafe_code)]

use plist::{Dictionary, Value};
use tunnelkeeper_import::{Field, Format, Imported, Rejected, detect, import};
use tunnelkeeper_profile::{Fragmentation, Ike, IkeMode, Profile, Settings, validate};

const CA: &str =
    "<ca>\n-----BEGIN CERTIFICATE-----\nMIIBfakeCAcert\n-----END CERTIFICATE-----\n</ca>";
const TLS_AUTH: &str = "key-direction 1\n<tls-auth>\n-----BEGIN OpenVPN Static key V1-----\n0123456789abcdef\n-----END OpenVPN Static key V1-----\n</tls-auth>";
const CERT_SECRET: &str = "CERTSECRETc3RhdGljY2VydA";
const KEY_SECRET: &str = "KEYSECRETcHJpdmF0ZWtleQ";

fn cert_key() -> String {
    format!(
        "<cert>\n-----BEGIN CERTIFICATE-----\n{CERT_SECRET}\n-----END CERTIFICATE-----\n</cert>\n<key>\n-----BEGIN PRIVATE KEY-----\n{KEY_SECRET}\n-----END PRIVATE KEY-----\n</key>"
    )
}

fn community() -> String {
    format!(
        "client\ndev tun\nproto udp\nremote vpn.example.com 1194\nresolv-retry infinite\nnobind\npersist-key\npersist-tun\nremote-cert-tls server\ncipher AES-256-GCM\nverb 3\n\
         route 10.1.0.0 255.255.0.0\nroute 192.0.2.10 255.255.255.255 net_gateway\nroute remote_host 255.255.255.255 net_gateway\n\
         route 10.9.9.9\n--route-ipv6 2001:db8:1::/48\n\
         dhcp-option DNS 10.1.0.53\ndhcp-option DOMAIN Corp.Example.com\ndhcp-option WINS 10.1.0.1\nblock-outside-dns\n\
         {CA}\n{}\n{TLS_AUTH}\n",
        cert_key()
    )
}

fn results(bytes: &[u8], format: Format, stem: &str) -> Vec<Result<Imported, Rejected>> {
    import(bytes, format, stem).expect("readable")
}

fn one(text: &str) -> Imported {
    let mut all = results(text.as_bytes(), Format::Ovpn, "Office VPN");
    assert_eq!(all.len(), 1);
    match all.remove(0) {
        Ok(i) => i,
        Err(r) => panic!("rejected: {:?}", r.errors),
    }
}

fn profile(i: &Imported) -> Profile {
    validate(&i.toml).expect("emitted TOML validates")
}

fn offers(i: &Imported) -> Vec<(Field, String)> {
    i.offers
        .iter()
        .map(|o| (o.field, o.value.trim().to_owned()))
        .collect()
}

fn config(p: &Profile) -> &str {
    match &p.settings {
        Settings::Openvpn(o) => &o.config,
        other => panic!("not openvpn: {other:?}"),
    }
}

fn nets(v: &[ipnet::IpNet]) -> Vec<String> {
    v.iter().map(ToString::to_string).collect()
}

#[test]
fn ovpn_community_converts_routes_dns_and_keys() {
    let i = one(&community());
    assert_eq!(i.name, "office-vpn");
    let p = profile(&i);
    assert_eq!(
        nets(p.routes.as_deref().unwrap()),
        ["10.1.0.0/16", "10.9.9.9/32", "2001:db8:1::/48"]
    );
    assert_eq!(nets(&p.exclude), ["192.0.2.10/32"]);
    assert_eq!(
        p.dns_servers
            .as_ref()
            .unwrap()
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>(),
        ["10.1.0.53"]
    );
    assert_eq!(p.dns_domains, ["corp.example.com"]);
    let cfg = config(&p);
    for gone in [
        "route",
        "dhcp-option",
        "block-outside-dns",
        "<cert>",
        "<key>",
    ] {
        assert!(!cfg.contains(gone), "{gone} left in config:\n{cfg}");
    }
    for kept in [
        "<ca>",
        "<tls-auth>",
        "key-direction 1",
        "remote vpn.example.com 1194",
    ] {
        assert!(cfg.contains(kept), "{kept} missing");
    }
    let o = offers(&i);
    assert_eq!(o.len(), 2);
    assert_eq!(o[0].0, Field::Cert);
    assert!(o[0].1.contains(CERT_SECRET));
    assert_eq!(o[1].0, Field::Key);
    assert!(o[1].1.contains(KEY_SECRET));
    assert!(
        i.notes
            .iter()
            .any(|n| n.starts_with("warning: `routes` replaces"))
    );
    assert!(i.notes.iter().any(|n| n.contains("Gateway host")));
    assert!(
        i.notes
            .iter()
            .any(|n| n.starts_with("warning: `dns_servers` replaces"))
    );
}

#[test]
fn ovpn_access_server_user_locked() {
    let text = format!(
        "# Automatically generated OpenVPN client config file\n\
         # OVPN_ACCESS_SERVER_USERNAME=alice.secret\n\
         # OVPN_ACCESS_SERVER_PROFILE=alice.secret@vpn.example.com/AUTOLOGIN\n\
         # OVPN_ACCESS_SERVER_CLI_PREF_ALLOW_WEB_IMPORT=True\n\
         setenv FORWARD_COMPATIBLE 1\nclient\nserver-poll-timeout 4\nnobind\n\
         remote vpn.example.com 1194 udp\nremote vpn.example.com 443 tcp\n\
         dev tun\ndev-type tun\nremote-cert-tls server\ntls-version-min 1.2\nreneg-sec 604800\n\
         tun-mtu 1420\nauth-user-pass\nverb 3\npush-peer-info\nsetenv opt block-outside-dns\n{CA}\n{TLS_AUTH}\n"
    );
    let i = one(&text);
    assert_eq!(offers(&i), [(Field::Username, "alice.secret".into())]);
    let p = profile(&i);
    assert_eq!(p.routes, None);
    assert!(matches!(&p.settings, Settings::Openvpn(o) if !o.client_cert));
    let cfg = config(&p);
    assert!(cfg.contains("auth-user-pass"));
    assert!(!cfg.contains("OVPN_ACCESS_SERVER_USERNAME"));
    assert!(!cfg.contains("block-outside-dns"));
    match &p.settings {
        Settings::Openvpn(o) => assert_eq!(o.remotes.len(), 2),
        _ => unreachable!(),
    }
}

#[test]
fn ovpn_access_server_autologin_offers_cert_and_key() {
    let text = format!(
        "# OVPN_ACCESS_SERVER_PROFILE=vpn.example.com/AUTOLOGIN\nclient\ndev tun\nremote vpn.example.com 1194 udp\n{CA}\n{}\n",
        cert_key()
    );
    let i = one(&text);
    let fields: Vec<Field> = i.offers.iter().map(|o| o.field).collect();
    assert_eq!(fields, [Field::Cert, Field::Key]);
    match &profile(&i).settings {
        Settings::Openvpn(o) => assert!(o.client_cert, "cert offered → client_cert (T24)"),
        _ => unreachable!(),
    }
}

#[test]
fn ovpn_auth_user_pass_block_and_file() {
    let i = one(&format!(
        "client\nremote vpn.example.com\n{CA}\n<auth-user-pass>\nbob\nhunter2-secret\n</auth-user-pass>\n"
    ));
    assert_eq!(
        offers(&i),
        [
            (Field::Username, "bob".into()),
            (Field::Password, "hunter2-secret".into())
        ]
    );
    let i = one(&format!(
        "client\nremote vpn.example.com\nauth-user-pass creds.txt\n{CA}\n"
    ));
    assert!(i.offers.is_empty());
    assert!(config(&profile(&i)).lines().any(|l| l == "auth-user-pass"));
}

#[test]
fn ovpn_route_nopull_sets_empty_lists() {
    let i = one(&format!(
        "client\nremote vpn.example.com\nroute-nopull\n{CA}\n"
    ));
    let p = profile(&i);
    assert_eq!(p.routes, Some(vec![]));
    assert_eq!(p.dns_servers, Some(vec![]));
    assert!(!config(&p).contains("route-nopull"));
    assert!(i.notes.iter().any(|n| n.contains("route-nopull")));
    assert!(!i.notes.iter().any(|n| n.starts_with("warning")));
}

#[test]
fn ovpn_redirect_gateway() {
    let p = profile(&one(&format!(
        "client\nremote vpn.example.com\nredirect-gateway def1 bypass-dhcp\n{CA}\n"
    )));
    assert_eq!(nets(p.routes.as_deref().unwrap()), ["0.0.0.0/0"]);
    let p = profile(&one(&format!(
        "client\nremote vpn.example.com\nredirect-gateway ipv6 !ipv4\n{CA}\n"
    )));
    assert_eq!(nets(p.routes.as_deref().unwrap()), ["::/0"]);
}

#[test]
fn ovpn_bad_line_in_secret_block_is_not_offered() {
    let long = "A".repeat(300);
    let text = format!(
        "client\nremote vpn.example.com\n{CA}\n<pkcs12>\n{long}\n</pkcs12>\n<key>\nKEY\u{1}SECRET\n</key>\n"
    );
    let all = results(text.as_bytes(), Format::Ovpn, "x");
    let Err(r) = &all[0] else {
        panic!("accepted a truncated secret")
    };
    let msgs: Vec<String> = r
        .errors
        .iter()
        .map(|e| format!("{}: {}", e.path, e.msg))
        .collect();
    assert!(
        msgs.iter()
            .any(|m| m.starts_with("openvpn.config:8: `<pkcs12>`: line 9")),
        "{msgs:?}"
    );
    assert!(
        msgs.iter()
            .any(|m| m.starts_with("openvpn.config:11: `<key>`: line 12")),
        "{msgs:?}"
    );
    for m in &msgs {
        assert!(
            !m.contains("AAAA") && !m.contains("SECRET"),
            "content leaked: {m}"
        );
    }
}

#[test]
fn ovpn_bom_stripped() {
    let i = one(&format!("\u{feff}client\nremote vpn.example.com\n{CA}\n"));
    profile(&i);
}

#[test]
fn ovpn_refused_lines_listed() {
    let text = format!(
        "{}up /etc/openvpn/up.sh\nscript-security 2\nroute intranet.example.com\nca ca.crt\n",
        community()
    );
    let all = results(text.as_bytes(), Format::Ovpn, "x");
    let Err(r) = &all[0] else { panic!("accepted") };
    let lines = text.lines().count();
    for (line, what) in [
        (lines - 3, "`up` refused"),
        (lines - 2, "`script-security` refused"),
        (lines - 1, "intranet.example.com"),
        (lines, "`ca` refused"),
    ] {
        let path = format!("openvpn.config:{line}");
        assert!(
            r.errors
                .iter()
                .any(|e| e.path == path && e.msg.contains(what)),
            "{path} {what}: {:?}",
            r.errors
        );
    }
}

fn dict(pairs: &[(&str, Value)]) -> Value {
    let mut d = Dictionary::new();
    for (k, v) in pairs {
        d.insert((*k).to_owned(), v.clone());
    }
    Value::Dictionary(d)
}

fn s(v: &str) -> Value {
    Value::String(v.to_owned())
}

fn n(v: i64) -> Value {
    Value::Integer(v.into())
}

fn vpn_plist() -> Value {
    let ipsec = dict(&[
        ("Name", s("Branch IPsec")),
        ("VpnType", n(1)),
        ("Server", s("198.51.100.7")),
        ("IKEVersion", n(1)),
        ("ExchangeMode", s("aggressive")),
        ("AuthMethod", n(0)),
        ("EnableXAuth", n(1)),
        ("Phase1Proposals", s("AES128|SHA256,AES256|SHA1")),
        ("Phase1DHGroupNew", s("18")),
        ("Phase1DHGroup", n(5)),
        ("Phase1KeyLifeSec", n(86400)),
        ("Phase2Proposals", s("AES128|SHA256,AES256|SHA1")),
        ("Phase2PFSEnabled", n(1)),
        ("Phase2DHGroup", n(18)),
        ("Phase2KeyLifeType", s("seconds")),
        ("Phase2KeyLifeSec", n(43200)),
        ("LocalID", s("")),
        ("EnableIkeFragmentation", n(0)),
        ("RemoteNetAddress", s("10.0.0.0/8")),
        ("User", s("carol")),
        ("AuthInfo", s("AUTHINFO-SECRET-BLOB")),
        ("ProxyPassword", s("PROXY-SECRET")),
    ]);
    let old_dh = dict(&[
        ("Name", s("Old DH")),
        ("VpnType", n(1)),
        ("Server", s("vpn2.example.com")),
        ("ExchangeMode", s("main")),
        ("EnableXAuth", n(1)),
        ("Phase1Proposals", s("AES256|SHA256")),
        ("Phase1DHGroup", n(14)),
        ("Phase2Proposals", s("AES256|SHA256")),
        ("Phase2PFSEnabled", n(0)),
    ]);
    let cert = dict(&[
        ("Name", s("Cert Auth")),
        ("VpnType", n(1)),
        ("Server", s("198.51.100.9")),
        ("AuthMethod", n(1)),
        ("EnableXAuth", n(1)),
        ("ExchangeMode", s("main")),
        ("Phase1Proposals", s("AES256|SHA256")),
        ("Phase1DHGroupNew", s("14")),
        ("Phase2Proposals", s("AES256|SHA256")),
    ]);
    let ssl = dict(&[
        ("Name", s("Head Office")),
        ("VpnType", n(0)),
        ("Server", s("ssl.example.com")),
        ("ServerPort", n(10443)),
        ("EnableCustomPort", n(1)),
        ("SSOEnabled", n(1)),
        ("ProxyUser", s("PROXY-USER-SECRET")),
    ]);
    let ssl_default_port = dict(&[
        ("Name", s("Plain")),
        ("VpnType", n(0)),
        ("Server", s("ssl2.example.com")),
        ("ServerPort", n(10443)),
        ("EnableCustomPort", n(0)),
    ]);
    dict(&[
        ("EnableIPSec", n(1)),
        (
            "Profiles",
            dict(&[
                ("A", ipsec),
                ("B", old_dh),
                ("C", cert),
                ("D", ssl),
                ("E", ssl_default_port),
            ]),
        ),
    ])
}

fn plist_bytes(binary: bool) -> Vec<u8> {
    let mut out = Vec::new();
    if binary {
        plist::to_writer_binary(&mut out, &vpn_plist()).unwrap();
    } else {
        plist::to_writer_xml(&mut out, &vpn_plist()).unwrap();
    }
    out
}

#[test]
fn forti_plist_maps_ipsec_and_ssl() {
    for binary in [false, true] {
        let bytes = plist_bytes(binary);
        assert_eq!(detect(&bytes), Format::FortiPlist);
        let all = results(&bytes, Format::FortiPlist, "vpn");
        assert_eq!(all.len(), 5);

        let a = all[0].as_ref().expect("A imports");
        assert_eq!(a.name, "branch-ipsec");
        let Settings::Ipsec(ip) = profile(a).settings else {
            panic!()
        };
        assert_eq!(ip.gateway, "198.51.100.7");
        assert_eq!(ip.ike, Ike::V1(IkeMode::Aggressive));
        // One proposal per pair, exact (V16): KWI-shaped.
        assert_eq!(
            ip.ike_proposals,
            ["aes128-sha256-modp8192", "aes256-sha1-modp8192"]
        );
        assert_eq!(
            ip.esp_proposals,
            ["aes128-sha256-modp8192", "aes256-sha1-modp8192"]
        );
        assert_eq!(ip.ike_lifetime_s, Some(86400));
        assert_eq!(ip.esp_lifetime_s, Some(43200));
        assert_eq!(ip.local_id, None);
        assert_eq!(offers(a), [(Field::Username, "carol".into())]);
        assert!(
            a.notes
                .iter()
                .any(|n| n.contains("`RemoteNetAddress` not imported"))
        );
        assert!(
            a.notes
                .iter()
                .any(|n| n.contains("add its networks to `routes`"))
        );

        let b = all[1].as_ref().expect("B imports");
        let Settings::Ipsec(ip) = profile(b).settings else {
            panic!()
        };
        assert_eq!(ip.ike, Ike::V1(IkeMode::Main));
        assert_eq!(ip.ike_proposals, ["aes256-sha256-modp2048"]);
        assert_eq!(ip.esp_proposals, ["aes256-sha256"]);

        let c = all[2].as_ref().expect_err("cert auth refused");
        assert_eq!(c.name, "cert-auth");
        assert!(c.errors.iter().any(|e| e.path == "Profiles.C.AuthMethod"));

        let d = all[3].as_ref().expect("D imports");
        let Settings::FortiSsl(f) = profile(d).settings else {
            panic!()
        };
        assert_eq!(f.gateway, "ssl.example.com:10443");
        assert!(d.notes.iter().any(|n| n.contains("SAML")));

        let e = all[4].as_ref().expect("E imports");
        let Settings::FortiSsl(f) = profile(e).settings else {
            panic!()
        };
        assert_eq!(f.gateway, "ssl2.example.com");
    }
}

const FORTI_XML: &str = r#"<?xml version="1.0" encoding="UTF-8"?>
<forticlient_configuration>
  <vpn>
    <sslvpn>
      <connections>
        <connection>
          <name>SSL Office</name>
          <server>ssl.example.com:10443</server>
          <username>Enc 0123456789abcdef0123456789abcdef</username>
          <password>SSL-PASSWORD-SECRET</password>
          <sso_enabled>1</sso_enabled>
        </connection>
      </connections>
    </sslvpn>
    <ipsecvpn>
      <connections>
        <connection>
          <name>Legacy</name>
          <ike_settings>
            <version>1</version>
            <server>198.51.100.20</server>
            <authentication_method>Preshared Key</authentication_method>
            <auth_data><preshared_key>Enc LEGACY-PSK-SECRET</preshared_key></auth_data>
            <mode>aggressive</mode>
            <dhgroup>5;</dhgroup>
            <xauth><enabled>1</enabled></xauth>
            <proposals><proposal>3DES|MD5</proposal><proposal>AES128|SHA1</proposal></proposals>
          </ike_settings>
          <ipsec_settings>
            <proposals><proposal>3DES|MD5</proposal></proposals>
          </ipsec_settings>
        </connection>
        <connection>
          <name>Branch</name>
          <ike_settings>
            <version>1</version>
            <server>vpn.example.com</server>
            <authentication_method>Preshared Key</authentication_method>
            <auth_data><preshared_key>Enc BRANCH-PSK-SECRET</preshared_key></auth_data>
            <mode>main</mode>
            <dhgroup>14;5;</dhgroup>
            <key_life>28800</key_life>
            <localid>branch-user</localid>
            <enable_ike_fragmentation>1</enable_ike_fragmentation>
            <xauth>
              <enabled>1</enabled>
              <username>dave</username>
              <password>XAUTH-PASSWORD-SECRET</password>
            </xauth>
            <proposals><proposal>AES256|SHA256</proposal></proposals>
          </ike_settings>
          <ipsec_settings>
            <remote_networks>
              <network><addr>10.20.0.0</addr><mask>255.255.0.0</mask></network>
              <network><addr>0.0.0.0</addr><mask>0.0.0.0</mask></network>
            </remote_networks>
            <dhgroup>14</dhgroup>
            <key_life_type>seconds</key_life_type>
            <key_life_seconds>1800</key_life_seconds>
            <pfs>1</pfs>
            <proposals><proposal>AES256|SHA256</proposal><proposal>AES 256GCM|PRF SHA256</proposal></proposals>
          </ipsec_settings>
        </connection>
        <connection>
          <name>Cert</name>
          <ike_settings>
            <server>198.51.100.30</server>
            <authentication_method>X509 Certificate</authentication_method>
            <mode>main</mode>
            <dhgroup>14</dhgroup>
            <xauth><enabled>1</enabled></xauth>
            <proposals><proposal>AES256|SHA256</proposal></proposals>
          </ike_settings>
          <ipsec_settings><proposals><proposal>AES256|SHA256</proposal></proposals></ipsec_settings>
        </connection>
      </connections>
    </ipsecvpn>
  </vpn>
</forticlient_configuration>
"#;

#[test]
fn forti_xml_maps_and_lists_refusals() {
    assert_eq!(detect(FORTI_XML.as_bytes()), Format::FortiXml);
    let all = results(FORTI_XML.as_bytes(), Format::FortiXml, "export");
    assert_eq!(all.len(), 4);

    let ssl = all[0].as_ref().expect("ssl imports");
    let Settings::FortiSsl(f) = profile(ssl).settings else {
        panic!()
    };
    assert_eq!(f.gateway, "ssl.example.com:10443");
    assert!(ssl.offers.is_empty(), "encrypted username is not offered");

    let legacy = all[1].as_ref().expect_err("3des/md5 refused");
    for path in ["ipsec.ike_proposals[0]", "ipsec.esp_proposals[0]"] {
        assert!(
            legacy
                .errors
                .iter()
                .any(|e| e.path == path && e.msg.contains("weak")),
            "{path}: {:?}",
            legacy.errors
        );
    }

    let branch = all[2].as_ref().expect("branch imports");
    let p = profile(branch);
    assert_eq!(nets(p.routes.as_deref().unwrap()), ["10.20.0.0/16"]);
    let Settings::Ipsec(ip) = p.settings else {
        panic!()
    };
    assert_eq!(ip.gateway, "vpn.example.com");
    assert_eq!(ip.ike, Ike::V1(IkeMode::Main));
    assert_eq!(ip.ike_proposals, ["aes256-sha256-modp2048-modp1536"]);
    assert_eq!(
        ip.esp_proposals,
        ["aes256-sha256-modp2048", "aes256gcm16-modp2048"]
    );
    assert_eq!(ip.local_id.as_deref(), Some("branch-user"));
    assert_eq!(ip.ike_lifetime_s, Some(28800));
    assert_eq!(ip.esp_lifetime_s, Some(1800));
    assert_eq!(offers(branch), [(Field::Username, "dave".into())]);

    let cert = all[3].as_ref().expect_err("cert refused");
    assert!(cert.errors[0].msg.contains("X509 Certificate"));
}

#[test]
fn forti_xml_refuses_dtd_and_garbage() {
    let dtd = "<?xml version=\"1.0\"?><!DOCTYPE x [<!ENTITY a \"aaaa\">]><x>&a;</x>";
    assert!(import(dtd.as_bytes(), Format::FortiXml, "x").is_err());
    assert!(import(b"<a><b></a>", Format::FortiXml, "x").is_err());
    assert!(import(b"<?xml version=\"1.0\"?><other/>", Format::FortiXml, "x").is_err());
    assert!(import(b"not a plist", Format::FortiPlist, "x").is_err());
}

#[test]
fn detect_formats() {
    assert_eq!(detect(b"client\nremote vpn.example.com\n"), Format::Ovpn);
    assert_eq!(detect("\u{feff}client\n".as_bytes()), Format::Ovpn);
    assert_eq!(detect(b"<ca>\nx\n</ca>\n"), Format::Ovpn);
    assert_eq!(detect(&plist_bytes(true)), Format::FortiPlist);
    assert_eq!(detect(&plist_bytes(false)), Format::FortiPlist);
    assert_eq!(
        detect(b"\n  <?xml version=\"1.0\"?><forticlient_configuration/>"),
        Format::FortiXml
    );
}

/// V15: no secret or username from any source reaches TOML, notes or
/// errors, accepted or rejected.
#[test]
fn import_keeps_secrets_out() {
    let secrets = [
        CERT_SECRET,
        KEY_SECRET,
        "alice.secret",
        "hunter2-secret",
        "AUTHINFO-SECRET-BLOB",
        "PROXY-SECRET",
        "PROXY-USER-SECRET",
        "carol",
        "SSL-PASSWORD-SECRET",
        "LEGACY-PSK-SECRET",
        "BRANCH-PSK-SECRET",
        "XAUTH-PASSWORD-SECRET",
        "dave",
        "0123456789abcdef0123456789abcdef",
    ];
    let pkcs = "<pkcs12>\nUEtDUzEyU0VDUkVUhunter2-secret\n</pkcs12>";
    let ovpn = [
        community(),
        format!("{}up /etc/up.sh\n", community()),
        format!(
            "# OVPN_ACCESS_SERVER_USERNAME=alice.secret\n# OVPN_ACCESS_SERVER_PROFILE=alice.secret@vpn.example.com\nclient\nremote vpn.example.com\n{CA}\n<auth-user-pass>\nalice.secret\nhunter2-secret\n</auth-user-pass>\n{pkcs}\n"
        ),
        format!(
            "# OVPN_ACCESS_SERVER_USERNAME=alice.secret\nclient\nremote vpn.example.com\n{}\nscript-security 2\n",
            cert_key()
        ),
    ];
    let mut runs: Vec<Vec<Result<Imported, Rejected>>> = ovpn
        .iter()
        .map(|t| results(t.as_bytes(), Format::Ovpn, "x"))
        .collect();
    runs.push(results(&plist_bytes(false), Format::FortiPlist, "x"));
    runs.push(results(&plist_bytes(true), Format::FortiPlist, "x"));
    runs.push(results(FORTI_XML.as_bytes(), Format::FortiXml, "x"));
    let (mut ok, mut rejected) = (0, 0);
    for r in runs.iter().flatten() {
        let text = match r {
            Ok(i) => {
                ok += 1;
                format!(
                    "{}\n{}\n{}\n{:?}",
                    i.name,
                    i.toml,
                    i.notes.join("\n"),
                    i.offers
                )
            }
            Err(r) => {
                rejected += 1;
                format!("{}\n{:?}", r.name, r.errors)
            }
        };
        for s in secrets {
            assert!(!text.contains(s), "`{s}` leaked into:\n{text}");
        }
    }
    assert!(ok >= 8 && rejected >= 4, "ok {ok}, rejected {rejected}");
}

/// V42: the source's IKE fragmentation choice reaches the Profile; unset
/// stays unset (the Profile default applies).
#[test]
fn ike_fragmentation_setting() {
    let frag = |r: &Result<Imported, Rejected>| {
        let Settings::Ipsec(ip) = profile(r.as_ref().expect("imports")).settings else {
            panic!()
        };
        ip.fragmentation
    };
    let plist = results(&plist_bytes(false), Format::FortiPlist, "vpn");
    assert_eq!(
        frag(&plist[0]),
        Some(Fragmentation::No),
        "EnableIkeFragmentation = 0"
    );
    assert_eq!(frag(&plist[1]), None, "key absent");
    let xml = results(FORTI_XML.as_bytes(), Format::FortiXml, "export");
    assert_eq!(
        frag(&xml[2]),
        Some(Fragmentation::Yes),
        "enable_ike_fragmentation = 1"
    );
}
