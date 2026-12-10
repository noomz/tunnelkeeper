//! FortiClient connections, read from `vpn.plist` or the XML export, →
//! Profile TOML (§C.profile T17). Readers fill [`Conn`] with settings only.

use ipnet::IpNet;

use crate::toml_out::Doc;
use crate::{Draft, Field};

pub(crate) struct Conn {
    pub name: String,
    /// The source's username; offered only when stored in plain text.
    pub username: Option<String>,
    pub notes: Vec<String>,
    /// `(path, message)` refusals found while reading.
    pub errors: Vec<(String, String)>,
    pub kind: Kind,
}

impl Conn {
    pub fn new(name: String, kind: Kind) -> Self {
        Conn {
            name,
            username: None,
            notes: Vec::new(),
            errors: Vec::new(),
            kind,
        }
    }
}

pub(crate) enum Kind {
    Ssl {
        /// `host`, `host:port`, as openconnect takes it.
        server: Option<String>,
        sso: bool,
    },
    Ipsec(Box<Ipsec>),
}

#[derive(Default)]
pub(crate) struct Ipsec {
    pub server: Option<String>,
    pub ike_version: Option<i64>,
    pub mode: Option<String>,
    pub xauth: bool,
    /// Phase 1 `ENC|AUTH` pairs as the source writes them.
    pub p1: Vec<String>,
    /// DH group numbers.
    pub p1_dh: Vec<String>,
    pub p2: Vec<String>,
    pub pfs: bool,
    pub p2_dh: Vec<String>,
    pub ike_life_s: Option<i64>,
    pub esp_life_s: Option<i64>,
    pub local_id: Option<String>,
    /// IKE fragmentation as the source sets it; None: not set (V42).
    pub fragmentation: Option<bool>,
    pub routes: Vec<IpNet>,
}

pub(crate) fn draft(c: Conn) -> Draft {
    let mut d = Draft::new(&c.name);
    d.notes = c.notes;
    for (path, msg) in c.errors {
        d.error(path, msg);
    }
    if let Some(user) = c.username.filter(|u| plain(u)) {
        d.offer(Field::Username, user);
        d.notes.push("username → keychain offer (Username)".into());
    }
    d.toml = match c.kind {
        Kind::Ssl { server, sso } => ssl(&mut d, server, sso),
        Kind::Ipsec(i) => ipsec(&mut d, *i),
    };
    d
}

/// Splits a list such as `14,5`, `5;` or `14 5`.
pub(crate) fn split_list(s: &str) -> Vec<String> {
    s.split([',', ';', ' ', '\t'])
        .filter(|p| !p.is_empty())
        .map(str::to_owned)
        .collect()
}

/// FortiClient writes encrypted values as `Enc` and hex digits.
fn plain(s: &str) -> bool {
    let s = s.trim();
    let hex = s
        .strip_prefix("Enc")
        .map(str::trim_start)
        .is_some_and(|r| r.len() >= 16 && r.bytes().all(|b| b.is_ascii_hexdigit()));
    !s.is_empty() && !hex
}

fn ssl(d: &mut Draft, server: Option<String>, sso: bool) -> Option<String> {
    let Some(server) = server else {
        d.error("server", "the connection names no server");
        return None;
    };
    if sso {
        d.notes
            .push("SAML login: connect opens a SAML prompt".into());
    }
    let mut doc = Doc::default();
    doc.int("version", 1)
        .str("protocol", "forti_ssl")
        .table("forti_ssl")
        .str("gateway", &server);
    Some(doc.finish())
}

fn ipsec(d: &mut Draft, i: Ipsec) -> Option<String> {
    let Some(server) = i.server else {
        d.error("server", "the connection names no server");
        return None;
    };
    let ike = match i.ike_version {
        None | Some(1) => "v1",
        Some(2) => "v2",
        Some(n) => {
            d.error("ike_version", format!("IKE version {n}: expected 1 or 2"));
            return None;
        }
    };
    let mut doc = Doc::default();
    doc.int("version", 1)
        .str("protocol", "ipsec")
        .str("gateway", &server);
    if i.routes.is_empty() {
        d.notes.push(
            "no routes imported: if the Gateway routes nothing on its own, add its networks to `routes`"
                .into(),
        );
    } else {
        let routes: Vec<String> = i.routes.iter().map(ToString::to_string).collect();
        doc.list("routes", &routes);
    }
    doc.table("ipsec").str("ike", ike);
    if ike == "v1" {
        match i.mode.map(|m| m.to_ascii_lowercase()).as_deref() {
            Some(m @ ("aggressive" | "main")) => {
                doc.str("mode", m);
            }
            Some(other) => d.error("mode", format!("`{other}`: expected aggressive or main")),
            None => d.error("mode", "no IKEv1 exchange mode"),
        }
        if !i.xauth {
            d.error(
                "xauth",
                "IKEv1 without XAuth: Profiles support psk+xauth only",
            );
        }
        doc.str("auth", "psk+xauth");
    } else {
        doc.str("auth", "psk+eap");
        d.notes
            .push("IKEv2: EAP authentication assumed (psk+eap); the source does not say".into());
    }
    let p1_dh: Vec<String> = i.p1_dh.iter().map(|g| dh(g)).collect();
    let p2_dh: Vec<String> = if i.pfs {
        if i.p2_dh.is_empty() {
            d.notes
                .push("PFS is on but no phase 2 DH group is given".into());
        }
        i.p2_dh.iter().map(|g| dh(g)).collect()
    } else {
        Vec::new()
    };
    let ike_p: Vec<String> = i.p1.iter().map(|p| proposal(p, true, &p1_dh)).collect();
    let esp_p: Vec<String> = i.p2.iter().map(|p| proposal(p, false, &p2_dh)).collect();
    doc.list("ike_proposals", &ike_p)
        .list("esp_proposals", &esp_p);
    if let Some(id) = i.local_id.filter(|s| !s.trim().is_empty()) {
        doc.str("local_id", &id);
    }
    if let Some(s) = i.ike_life_s.filter(|s| *s > 0) {
        doc.int("ike_lifetime_s", s);
    }
    if let Some(s) = i.esp_life_s.filter(|s| *s > 0) {
        doc.int("esp_lifetime_s", s);
    }
    if let Some(on) = i.fragmentation {
        doc.str("fragmentation", if on { "yes" } else { "no" });
    }
    Some(doc.finish())
}

/// One FortiClient `ENC|AUTH` pair → one strongSwan proposal with the
/// given DH groups. Names it cannot map pass through lowercased, so the
/// validator lists them (`3des`, `md5`).
fn proposal(pair: &str, ike: bool, dh: &[String]) -> String {
    let mut parts = pair.split('|');
    let enc = squash(parts.next().unwrap_or(""));
    let (enc, aead) = match enc.as_str() {
        "AES128GCM" => ("aes128gcm16".to_owned(), true),
        "AES192GCM" => ("aes192gcm16".to_owned(), true),
        "AES256GCM" => ("aes256gcm16".to_owned(), true),
        "CHACHA20POLY1305" => ("chacha20poly1305".to_owned(), true),
        other => (other.to_ascii_lowercase(), false),
    };
    let mut tokens = vec![enc];
    if let Some(auth) = parts.next() {
        let auth = squash(auth);
        let hash = auth
            .strip_prefix("PRF")
            .unwrap_or(&auth)
            .to_ascii_lowercase();
        // AEAD takes no integrity algorithm; in IKE the hash becomes the prf.
        match (aead, ike) {
            (true, true) => tokens.push(format!("prf{hash}")),
            (true, false) => {}
            (false, _) => tokens.push(hash),
        }
    }
    tokens.extend(parts.map(|p| squash(p).to_ascii_lowercase()));
    tokens.extend(dh.iter().cloned());
    tokens.join("-")
}

fn squash(s: &str) -> String {
    s.chars()
        .filter(|c| !c.is_whitespace())
        .collect::<String>()
        .to_ascii_uppercase()
}

/// IANA DH group number → strongSwan name.
fn dh(group: &str) -> String {
    let name = match group.trim().parse::<u32>() {
        Ok(1) => "modp768",
        Ok(2) => "modp1024",
        Ok(5) => "modp1536",
        Ok(14) => "modp2048",
        Ok(15) => "modp3072",
        Ok(16) => "modp4096",
        Ok(17) => "modp6144",
        Ok(18) => "modp8192",
        Ok(19) => "ecp256",
        Ok(20) => "ecp384",
        Ok(21) => "ecp521",
        Ok(31) => "curve25519",
        Ok(32) => "curve448",
        Ok(n) => return format!("dh{n}"),
        Err(_) => return group.trim().to_ascii_lowercase(),
    };
    name.to_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn proposals() {
        let dh18 = [dh("18")];
        assert_eq!(
            proposal("AES128|SHA256", true, &dh18),
            "aes128-sha256-modp8192"
        );
        assert_eq!(proposal("aes256|sha1", false, &[]), "aes256-sha1");
        assert_eq!(
            proposal("AES256GCM|SHA384", true, &dh18),
            "aes256gcm16-prfsha384-modp8192"
        );
        assert_eq!(
            proposal("AES 256GCM|PRF SHA256", false, &dh18),
            "aes256gcm16-modp8192"
        );
        assert_eq!(
            proposal("3DES|MD5", true, &[dh("5"), dh("14")]),
            "3des-md5-modp1536-modp2048"
        );
        assert_eq!(dh("99"), "dh99");
        assert_eq!(split_list("14;5;"), ["14", "5"]);
        assert_eq!(split_list("18, 14"), ["18", "14"]);
    }

    #[test]
    fn plain_usernames() {
        assert!(plain("alice"));
        assert!(plain("Encarnacion"));
        assert!(!plain("Enc 3f9a0b1c2d3e4f5a6b7c8d9e"));
        assert!(!plain("Enc3f9a0b1c2d3e4f5a6b7c8d9e"));
        assert!(!plain("  "));
    }
}
