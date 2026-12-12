use super::*;
use tunnelkeeper_api::wire::PromptKind;

fn profile(toml: &str) -> Profile {
    tunnelkeeper_profile::validate(toml).unwrap_or_else(|e| panic!("{e:?}"))
}

fn rows(g: &[Group]) -> Vec<(String, String)> {
    g.iter()
        .flat_map(|g| {
            g.rows
                .iter()
                .map(|l| (l.label.to_string(), l.value.clone()))
        })
        .collect()
}

fn get(r: &[(String, String)], label: &str) -> String {
    r.iter()
        .find(|(l, _)| l == label)
        .unwrap_or_else(|| panic!("no {label} in {r:?}"))
        .1
        .clone()
}

#[test]
fn prefs_default_on_saved_and_read_back() {
    let dir = tempfile::tempdir().unwrap();
    assert_eq!(Prefs::load(dir.path()), Prefs::default());
    let mut p = Prefs::default();
    assert!(p.set("progress_window", false) && p.set("notify_connected", false));
    assert!(!p.set("nope", false));
    p.save(dir.path()).unwrap();
    assert_eq!(Prefs::load(dir.path()), p);
    // Keys a later version adds read as on; junk reads as defaults.
    std::fs::write(dir.path().join(FILE), br#"{"notify_connected": false}"#).unwrap();
    let q = Prefs::load(dir.path());
    assert!(q.progress_window && !q.notify_connected);
    std::fs::write(dir.path().join(FILE), b"{").unwrap();
    assert_eq!(Prefs::load(dir.path()), Prefs::default());
}

/// V44 (pure part): switches hide outcome notes only; prompts, refusals and an own Connect's
/// failure no window shows always post.
#[test]
fn prefs_never_hide_prompts_refusals_or_own_failures() {
    let off = Prefs {
        progress_window: false,
        notify_connecting: false,
        notify_connected: false,
        notify_problems: false,
        new_version: false,
    };
    let p = "office".to_string();
    assert!(!off.shows(&Note::Connecting(p.clone()), false));
    assert!(!off.shows(&Note::Up(p.clone()), false));
    assert!(!off.shows(&Note::Dropped(p.clone()), false));
    assert!(!off.shows(&Note::Failed(p.clone(), None), false));
    assert!(off.shows(&Note::Failed(p.clone(), None), true));
    assert!(off.shows(&Note::Prompt(p.clone(), PromptKind::Password), false));
    assert!(off.shows(&Note::Refused(p.clone(), "x".into()), false));
    assert!(Prefs::default().shows(&Note::Up(p), false));
}

#[test]
fn proposals_in_words() {
    assert_eq!(
        proposal("aes256-sha256-modp2048", false),
        "AES-256 · SHA-256 · DH group 14"
    );
    assert_eq!(
        proposal("aes256gcm16-prfsha384-ecp384", false),
        "AES-256-GCM · PRF SHA-384 · DH group 20"
    );
    assert_eq!(
        proposal("aes128-sha1-modp1024-esn", true),
        "AES-128 · SHA-1 · PFS group 2 · ESN"
    );
    assert_eq!(proposal("chacha20poly1305", true), "ChaCha20-Poly1305");
}

#[test]
fn ipsec_details_in_plain_words_with_defaults() {
    let p = profile(
        r#"version = 1
protocol = "ipsec"
gateway = "vpn.example.com"
routes = ["10.0.0.0/8", "172.16.0.0/12"]
dns_servers = ["10.0.0.53"]
dns_domains = ["corp.example"]
[ipsec]
ike = "v1"
mode = "aggressive"
auth = "psk+xauth"
ike_proposals = ["aes256-sha256-modp2048"]
esp_proposals = ["aes256-sha256-modp2048", "aes128-sha1"]
ike_lifetime_s = 28800
"#,
    );
    let r = rows(&details(&p));
    assert_eq!(get(&r, "Protocol"), "IPsec");
    assert_eq!(get(&r, "Gateway"), "vpn.example.com");
    assert_eq!(get(&r, "Routes"), "10.0.0.0/8\n172.16.0.0/12\n(only these)");
    assert_eq!(get(&r, "DNS for"), "corp.example");
    assert_eq!(get(&r, "IKE"), "version 1, aggressive mode");
    assert_eq!(get(&r, "Phase 1"), "AES-256 · SHA-256 · DH group 14");
    assert_eq!(
        get(&r, "Phase 2"),
        "AES-256 · SHA-256 · PFS group 14\nAES-128 · SHA-1"
    );
    assert_eq!(get(&r, "Phase 1 lifetime"), "8 h");
    assert_eq!(get(&r, "Phase 2 lifetime"), "1 h (strongSwan default)");
    assert_eq!(get(&r, "Dead peer check"), "every 30 s (default)");
    // T57: unset fragmentation on IKEv1 resolves to off, shown as the default.
    assert_eq!(get(&r, "IKE fragments"), "off (default)");
    assert_eq!(get(&r, "Remote ID"), "any (default)");
    assert_eq!(get(&r, "IPv6 on a full Tunnel"), "blocked (default)");
    assert!(r.iter().all(|(l, _)| l != "Kept outside"));
}

#[test]
fn other_protocols_in_plain_words() {
    let ovpn = profile(
        "version = 1\nprotocol = \"openvpn\"\n[openvpn]\nconfig = \"\"\"\nclient\ndev tun\nremote vpn.example.com 1194 udp\nremote b.example.com\n\"\"\"\nclient_cert = true\n",
    );
    let r = rows(&details(&ovpn));
    assert_eq!(get(&r, "Gateway"), "vpn.example.com\nb.example.com");
    assert_eq!(
        get(&r, "Servers"),
        "vpn.example.com:1194 (udp)\nb.example.com"
    );
    assert_eq!(get(&r, "Client certificate"), "asked for at connect");
    assert_eq!(get(&r, "Routes"), "as the Gateway sends them");

    let gp = profile(
        "version = 1\nprotocol = \"globalprotect\"\n[globalprotect]\nportal = \"portal.example.com\"\nhip = true\n",
    );
    let r = rows(&details(&gp));
    assert_eq!(get(&r, "Portal"), "portal.example.com");
    assert_eq!(get(&r, "Gateway"), "portal.example.com");
    assert_eq!(get(&r, "HIP report"), "sent");
    assert_eq!(
        get(&r, "Server key"),
        "checked against the system's trusted certificates"
    );

    let forti = profile(&format!(
        "version = 1\nprotocol = \"forti_ssl\"\n[forti_ssl]\ngateway = \"ssl.example.com:10443\"\nsaml = true\nserver_cert_sha256 = \"{}\"\n",
        "ab".repeat(32)
    ));
    let r = rows(&details(&forti));
    assert_eq!(
        get(&r, "Sign-in"),
        "single sign-on in a browser window (SAML)"
    );
    assert_eq!(get(&r, "Server key"), "pinned (SHA-256 abababababab…)");
}

#[test]
fn saved_fields_named_never_valued() {
    let l = |f: &str, stale| Listed {
        field: f.into(),
        stale,
    };
    assert_eq!(
        saved(&[l("username", false), l("psk", true)]),
        vec![
            SavedField {
                name: "Username".into(),
                stale: false
            },
            SavedField {
                name: "Pre-shared key".into(),
                stale: true
            },
        ]
    );
}

#[test]
fn import_uses_the_cli_pipeline() {
    let ovpn = b"client\ndev tun\nremote vpn.example.com 1194 udp\n<auth-user-pass>\nme\npw\n</auth-user-pass>\n";
    let p = prepare(ovpn, "/Users/x/Downloads/Office VPN.ovpn").unwrap();
    assert_eq!(p.ready.len(), 1);
    let r = &p.ready[0];
    assert!(
        tunnelkeeper_profile::validate_name(&r.name).is_ok(),
        "{}",
        r.name
    );
    assert!(tunnelkeeper_profile::validate(&r.toml).is_ok());
    // V15: the Profile holds no credential; they ride as offers.
    assert!(!r.toml.contains("pw"), "{}", r.toml);
    let fields: Vec<&str> = r.offers.iter().map(|(f, _)| f.as_str()).collect();
    assert_eq!(fields, ["username", "password"]);

    let bad = prepare(
        b"client\ndev tun\nremote a.example\nscript-security 2\n",
        "bad.ovpn",
    )
    .unwrap();
    assert!(bad.ready.is_empty());
    assert!(
        bad.notes.iter().any(|n| n.contains("not imported")),
        "{:?}",
        bad.notes
    );

    assert!(prepare(&vec![b'#'; IMPORT_MAX + 1], "big.ovpn").is_err());
}
