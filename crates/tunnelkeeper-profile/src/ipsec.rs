//! `[ipsec]`: IKE version, mode, auth, exact proposals and their algorithm
//! allowlist (§C.profile T15).

use toml::Table;

use crate::profile::{Fragmentation, Ike, IkeMode, Ipsec};
use crate::walk::{Errors, Fields};

const PATH: &str = "ipsec";

const ENCRYPTION: &[&str] = &["aes128", "aes192", "aes256"];
const AEAD: &[&str] = &[
    "aes128gcm16",
    "aes192gcm16",
    "aes256gcm16",
    "chacha20poly1305",
];
const INTEGRITY: &[&str] = &["sha1", "sha256", "sha384", "sha512"];
const PRF: &[&str] = &["prfsha1", "prfsha256", "prfsha384", "prfsha512"];
const DH: &[&str] = &[
    "modp1024",
    "modp1536",
    "modp2048",
    "modp3072",
    "modp4096",
    "modp6144",
    "modp8192",
    "ecp256",
    "ecp384",
    "ecp521",
    "curve25519",
    "x25519",
    "curve448",
    "x448",
];
const ESN: &[&str] = &["esn", "noesn"];
const WEAK: &[&str] = &["3des", "des", "md5", "null", "modp768"];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Kind {
    Ike,
    Esp,
}

pub(crate) fn read(t: &Table, gateway: Option<String>, errs: &mut Errors) -> Option<Ipsec> {
    let mut f = Fields::new(PATH, t);
    let version = f.required_str("ike", errs).and_then(|v| match v {
        "v1" | "v2" => Some(v),
        other => {
            errs.add(
                f.path("ike"),
                format!("`{other}`: expected \"v1\" or \"v2\""),
            );
            None
        }
    });
    let mode = f.str("mode", errs);
    let auth = f.required_str("auth", errs);
    let ike = match version {
        Some("v1") => {
            let mode = match mode {
                Some("aggressive") => Some(IkeMode::Aggressive),
                Some("main") => Some(IkeMode::Main),
                Some(other) => {
                    errs.add(
                        f.path("mode"),
                        format!("`{other}`: expected \"aggressive\" or \"main\""),
                    );
                    None
                }
                None => {
                    errs.add(
                        f.path("mode"),
                        "required for ike = \"v1\": \"aggressive\" or \"main\"",
                    );
                    None
                }
            };
            mode.map(Ike::V1)
        }
        Some(_) => {
            if mode.is_some() {
                errs.add(f.path("mode"), "only for ike = \"v1\"");
            }
            Some(Ike::V2)
        }
        None => None,
    };
    match (ike, auth) {
        (Some(ike), Some(auth)) if auth != ike.auth() => {
            let v = if matches!(ike, Ike::V2) { "v2" } else { "v1" };
            errs.add(
                f.path("auth"),
                format!("ike = \"{v}\" uses auth = \"{}\"", ike.auth()),
            );
        }
        (None, Some(auth)) if !matches!(auth, "psk+xauth" | "psk+eap") => {
            errs.add(
                f.path("auth"),
                format!("`{auth}`: expected \"psk+xauth\" (v1) or \"psk+eap\" (v2)"),
            );
        }
        _ => {}
    }
    let ike_proposals = proposals(&mut f, "ike_proposals", Kind::Ike, errs);
    let esp_proposals = proposals(&mut f, "esp_proposals", Kind::Esp, errs);
    let local_id = identity(&mut f, "local_id", errs);
    let remote_id = identity(&mut f, "remote_id", errs);
    let to_u32 = |n: i64| u32::try_from(n).ok();
    let dpd_s = f.int("dpd_s", 1..=3600, errs).and_then(to_u32);
    let ike_lifetime_s = f.int("ike_lifetime_s", 60..=604_800, errs).and_then(to_u32);
    let esp_lifetime_s = f.int("esp_lifetime_s", 60..=604_800, errs).and_then(to_u32);
    let fragmentation = f.str("fragmentation", errs).and_then(|v| {
        let frag = match v {
            "yes" => Fragmentation::Yes,
            "accept" => Fragmentation::Accept,
            "force" => Fragmentation::Force,
            "no" => Fragmentation::No,
            other => {
                errs.add(
                    f.path("fragmentation"),
                    format!("`{other}`: expected \"yes\", \"accept\", \"force\" or \"no\""),
                );
                return None;
            }
        };
        if frag == Fragmentation::Force && ike == Some(Ike::V2) {
            errs.add(
                f.path("fragmentation"),
                "\"force\" is for ike = \"v1\" only",
            );
            return None;
        }
        Some(frag)
    });
    f.finish(errs);
    Some(Ipsec {
        gateway: gateway?,
        ike: ike?,
        ike_proposals: ike_proposals?,
        esp_proposals: esp_proposals?,
        local_id,
        remote_id,
        dpd_s,
        ike_lifetime_s,
        esp_lifetime_s,
        fragmentation,
    })
}

/// A required, non-empty list, kept verbatim: what the Profile lists is
/// what the Daemon sends (V16).
fn proposals(f: &mut Fields<'_>, key: &str, kind: Kind, errs: &mut Errors) -> Option<Vec<String>> {
    if f.raw(key).is_none() {
        errs.add(f.path(key), "required: the Gateway's exact proposals");
        return None;
    }
    let items = f.str_list(key, errs)?;
    if items.is_empty() {
        errs.add(f.path(key), "list at least one proposal");
        return None;
    }
    let mut ok = true;
    for (path, p) in &items {
        if let Err(m) = check_proposal(p, kind) {
            errs.add(path.clone(), m);
            ok = false;
        }
    }
    ok.then(|| items.into_iter().map(|(_, p)| p.to_owned()).collect())
}

/// One proposal in strongSwan grammar, every token allowlisted.
pub(crate) fn check_proposal(p: &str, kind: Kind) -> Result<(), String> {
    if p.contains('!') {
        return Err(format!(
            "`{p}`: `!` refused: it lets charon append proposals (V16)"
        ));
    }
    let (mut encr, mut aead, mut integ, mut prf, mut dh) = (0, 0, 0, 0, 0);
    for token in p.split('-') {
        let is = |list: &[&str]| list.contains(&token);
        match token {
            "" => return Err(format!("`{p}`: empty algorithm")),
            "default" => {
                return Err(format!(
                    "`{p}`: `default` refused: it appends charon's defaults (V16)"
                ));
            }
            _ if is(WEAK) => return Err(format!("`{p}`: `{token}` refused: weak")),
            _ if is(ENCRYPTION) => encr += 1,
            _ if is(AEAD) => aead += 1,
            _ if is(INTEGRITY) => integ += 1,
            _ if is(DH) => dh += 1,
            _ if is(PRF) && kind == Kind::Ike => prf += 1,
            _ if is(ESN) && kind == Kind::Esp => {}
            _ if is(PRF) => return Err(format!("`{p}`: `{token}` is for IKE, not ESP")),
            _ if is(ESN) => return Err(format!("`{p}`: `{token}` is for ESP, not IKE")),
            _ => return Err(format!("`{p}`: `{token}` is not an allowed algorithm")),
        }
    }
    let rule = match (encr, aead) {
        (0, 0) => Some("needs an encryption algorithm"),
        (1.., 1..) => Some("mixes AEAD and non-AEAD encryption"),
        (1.., 0) if integ == 0 => Some("needs an integrity algorithm"),
        (0, 1..) if integ > 0 => Some("AEAD encryption takes no integrity algorithm"),
        (0, 1..) if kind == Kind::Ike && prf == 0 => Some("AEAD encryption in IKE needs a prf"),
        _ if kind == Kind::Ike && dh == 0 => Some("needs a DH group"),
        _ => None,
    };
    match rule {
        Some(why) => Err(format!("`{p}`: {why}")),
        None => Ok(()),
    }
}

fn identity(f: &mut Fields<'_>, key: &str, errs: &mut Errors) -> Option<String> {
    let s = f.str(key, errs)?;
    let ok = (1..=255).contains(&s.len()) && !s.chars().any(char::is_control) && s.trim() == s;
    if !ok {
        errs.add(
            f.path(key),
            "1 to 255 characters, no control characters, no surrounding spaces",
        );
    }
    ok.then(|| s.to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn proposal_grammar() {
        for p in [
            "aes128-sha256-modp8192",
            "aes256-aes128-sha256-modp8192",
            "aes256-sha1-modp1536",
            "aes256gcm16-prfsha256-ecp384",
            "chacha20poly1305-prfsha512-curve25519",
        ] {
            assert_eq!(check_proposal(p, Kind::Ike), Ok(()), "{p}");
        }
        for p in [
            "aes128-sha256-modp8192",
            "aes256gcm16",
            "aes256-sha256-esn",
            "aes128-sha1",
        ] {
            assert_eq!(check_proposal(p, Kind::Esp), Ok(()), "{p}");
        }
        for (p, kind, why) in [
            ("3des-sha1-modp1024", Kind::Ike, "weak"),
            ("aes128-md5-modp2048", Kind::Ike, "weak"),
            ("aes128-sha256-modp768", Kind::Esp, "weak"),
            ("aes128-sha256-modp8192!", Kind::Ike, "V16"),
            ("default", Kind::Esp, "V16"),
            ("aes128-sha256-default", Kind::Ike, "V16"),
            ("aes128-sha256", Kind::Ike, "DH group"),
            ("aes128gcm16-modp2048", Kind::Ike, "prf"),
            ("aes128-modp2048", Kind::Esp, "integrity"),
            ("aes128gcm16-sha256", Kind::Esp, "takes no integrity"),
            ("aes128-aes128gcm16-sha256", Kind::Esp, "mixes"),
            ("aes128-sha256-modp2048-esn", Kind::Ike, "for ESP"),
            ("aes128-sha256-prfsha256", Kind::Esp, "for IKE"),
            ("aes128-sha256--modp2048", Kind::Ike, "empty"),
            ("AES128-sha256-modp2048", Kind::Ike, "not an allowed"),
            ("sha256-modp2048", Kind::Ike, "encryption"),
        ] {
            let err = check_proposal(p, kind).unwrap_err();
            assert!(err.contains(why), "{p}: {err}");
        }
    }
}
