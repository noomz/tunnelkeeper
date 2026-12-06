//! Prompt windows (§C.gui): what one shows, and how what the user submits becomes an answer.

use std::collections::BTreeMap;
use std::fmt;

use serde::{Deserialize, Serialize};
use tunnelkeeper_api::wire::{AnswerValues, PromptField, PromptInfo, PromptKind};
use tunnelkeeper_import::{Pkcs12Error, pkcs12_to_pem};
use tunnelkeeper_keychain::Fill;
use zeroize::{Zeroize, Zeroizing};

use crate::model::{clean, prompt_name};

/// Larger certificate or key files are refused.
const FILE_MAX: usize = 256 * 1024;

/// What the window renders. Holds no value, only which fields are saved.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct View {
    /// The Profile; `subtitle` says what is asked.
    pub title: String,
    pub subtitle: String,
    pub kind: PromptKind,
    /// Fields the user fills in.
    pub fields: Vec<FieldView>,
    /// Labels of fields answered from saved values.
    pub saved: Vec<String>,
    /// SAML without a usable `saml_server` (older Daemon): the page to open by hand, the cookie
    /// typed. Only https (V32). Otherwise the built-in window answers (T32).
    pub login_url: Option<String>,
    /// Set when the prompt cannot be answered here.
    pub refused: Option<String>,
    pub offer_save: bool,
    pub expires_in_s: u64,
    pub errors: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct FieldView {
    pub name: String,
    pub label: String,
    pub secret: bool,
    pub blob: bool,
    /// A .p12/.pfx file here also gives the key.
    pub pkcs12: bool,
}

/// What the window sends back.
#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct Submitted {
    #[serde(default)]
    pub values: BTreeMap<String, String>,
    #[serde(default)]
    pub files: BTreeMap<String, Vec<u8>>,
    #[serde(default)]
    pub p12_password: Option<String>,
    #[serde(default)]
    pub save: bool,
}

impl Drop for Submitted {
    fn drop(&mut self) {
        self.values.values_mut().for_each(Zeroize::zeroize);
        self.files.values_mut().for_each(Zeroize::zeroize);
        self.p12_password.zeroize();
    }
}

impl fmt::Debug for Submitted {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Submitted")
            .field("values", &self.values.keys())
            .field("files", &self.files.keys())
            .finish_non_exhaustive()
    }
}

/// The Gateway's label as sent; without one, the field name with a capital first letter (T47:
/// `password` → "Password").
fn label(f: &PromptField) -> String {
    let l = f.label.as_deref().map(clean).unwrap_or_default();
    if !l.is_empty() {
        return l;
    }
    let name = clean(&f.name);
    let mut c = name.chars();
    c.next()
        .map(|first| first.to_uppercase().chain(c).collect())
        .unwrap_or_default()
}

/// The SAML page, when it may be shown.
fn https(p: &PromptInfo) -> Option<String> {
    let u = p.login_url.as_deref()?;
    // Compared as is: a clean URL has nothing for `clean` to remove.
    (u.starts_with("https://") && clean(u) == u).then(|| u.to_owned())
}

/// The line under the Profile name (T47).
fn subtitle(k: PromptKind) -> String {
    if k == PromptKind::Notice {
        return "Message from the Gateway".into();
    }
    let name = prompt_name(k);
    let mut c = name.chars();
    let first = c
        .next()
        .map(|f| f.to_uppercase().collect::<String>())
        .unwrap_or_default();
    format!("{first}{} needed to connect", c.as_str())
}

fn p12_ok(fill: &Fill) -> bool {
    fill.ask.iter().any(|f| f.name == "key" && f.blob)
}

pub fn view(
    p: &PromptInfo,
    profile: &str,
    fill: &Fill,
    has_store: bool,
    expires_in_s: u64,
    errors: Vec<String>,
) -> View {
    let login_url = https(p);
    let refused = (p.kind == PromptKind::Saml && login_url.is_none()).then(|| {
        "The Gateway sent a login page that is not https, so Tunnelkeeper does not open it. \
             Ask your VPN admin about the SAML login address."
            .to_owned()
    });
    let p12 = p12_ok(fill);
    View {
        title: profile.to_owned(),
        subtitle: subtitle(p.kind),
        kind: p.kind,
        fields: fill
            .ask
            .iter()
            .map(|f| FieldView {
                name: f.name.clone(),
                label: label(f),
                secret: f.secret,
                blob: f.blob,
                pkcs12: f.blob && f.name == "cert" && p12,
            })
            .collect(),
        saved: p
            .fields
            .iter()
            .filter(|f| fill.values.0.contains_key(&f.name))
            .map(label)
            .collect(),
        login_url,
        refused,
        offer_save: has_store && fill.asks_reusable(),
        expires_in_s,
        errors,
    }
}

/// The values the user typed for `fill.ask`, or what to tell them.
pub fn typed(fill: &Fill, s: &Submitted) -> Result<AnswerValues, Vec<String>> {
    let mut out = AnswerValues::default();
    let mut errors = Vec::new();
    let p12 = p12_ok(fill);
    for f in &fill.ask {
        if out.0.contains_key(&f.name) {
            continue;
        }
        if !f.blob {
            match s.values.get(&f.name) {
                Some(v) if !v.is_empty() => {
                    out.0.insert(f.name.clone(), v.clone());
                }
                _ => errors.push(format!("{}: empty", label(f))),
            }
            continue;
        }
        let Some(bytes) = s.files.get(&f.name).filter(|b| !b.is_empty()) else {
            errors.push(format!("{}: no file chosen", label(f)));
            continue;
        };
        if bytes.len() > FILE_MAX {
            errors.push(format!("{}: file too large", label(f)));
            continue;
        }
        if let Ok(text) = std::str::from_utf8(bytes)
            && text.contains("-----BEGIN ")
        {
            out.0.insert(f.name.clone(), text.to_owned());
            continue;
        }
        if f.name != "cert" || !p12 {
            errors.push(format!("{}: not a PEM file", label(f)));
            continue;
        }
        let password = Zeroizing::new(s.p12_password.clone().unwrap_or_default());
        match pkcs12_to_pem(bytes, &password) {
            Ok(c) => {
                out.0.insert("cert".into(), c.cert.to_string());
                out.0.insert("key".into(), c.key.to_string());
            }
            Err(e) => {
                errors.push(match e {
                    Pkcs12Error::WrongPassword => "PKCS#12 password is wrong".into(),
                    e => e.to_string(),
                });
                // The bundle would have answered the key too: do not also ask for it.
                break;
            }
        }
    }
    if errors.is_empty() {
        Ok(out)
    } else {
        Err(errors)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::fixture::{field, prompt};
    use tunnelkeeper_keychain::{MemStore, Store, Vault};

    fn submitted(values: &[(&str, &str)]) -> Submitted {
        let mut s = Submitted::default();
        s.values = values
            .iter()
            .map(|(k, v)| ((*k).into(), (*v).into()))
            .collect();
        s
    }

    fn submitted_files(files: BTreeMap<String, Vec<u8>>, p12: Option<&str>) -> Submitted {
        let mut s = Submitted::default();
        s.files = files;
        s.p12_password = p12.map(str::to_owned);
        s
    }

    fn fill(p: &PromptInfo, store: MemStore) -> Fill {
        Vault::new("corp", Some(Box::new(store))).fill(p)
    }

    #[test]
    fn saved_fields_are_named_but_never_shown() {
        let p = prompt(
            1,
            1,
            None,
            vec![
                field("username", false, false),
                field("password", true, false),
            ],
        );
        let store = MemStore::default();
        store.put("corp", "password", "hunter2-secret").unwrap();
        let f = fill(&p, store);
        let v = view(&p, "corp", &f, true, 100, vec![]);
        assert_eq!(v.fields.len(), 1);
        assert_eq!(v.saved, ["Password"]);
        assert!(v.offer_save);
        let json = serde_json::to_string(&v).unwrap();
        assert!(!json.contains("hunter2-secret"), "{json}");
    }

    #[test]
    fn one_time_prompt_offers_no_save() {
        let p = prompt(1, 1, None, vec![field("otp", true, true)]);
        let f = fill(&p, MemStore::default());
        assert!(!view(&p, "corp", &f, true, 1, vec![]).offer_save);
    }

    #[test]
    fn empty_fields_are_refused_before_sending() {
        let p = prompt(
            1,
            1,
            None,
            vec![
                field("username", false, false),
                field("password", true, false),
            ],
        );
        let f = fill(&p, MemStore::default());
        let errs = typed(&f, &submitted(&[("username", "al")])).unwrap_err();
        assert_eq!(errs, ["Password: empty"]);
        let ok = typed(
            &f,
            &submitted(&[("username", "al"), ("password", "pw"), ("x", "y")]),
        )
        .unwrap();
        assert_eq!(ok.0.len(), 2, "unknown fields are dropped");
    }

    fn cert_prompt() -> PromptInfo {
        let blob = |n| PromptField {
            blob: true,
            ..field(n, true, false)
        };
        let mut p = prompt(1, 1, None, vec![blob("cert"), blob("key")]);
        p.kind = PromptKind::Certificate;
        p
    }

    #[test]
    fn certificate_files() {
        let p = cert_prompt();
        let f = fill(&p, MemStore::default());
        assert!(view(&p, "corp", &f, true, 1, vec![]).fields[0].pkcs12);
        let pem = |s: &str| format!("-----BEGIN {s}-----\nAAAA\n-----END {s}-----\n").into_bytes();
        let files = BTreeMap::from([
            ("cert".into(), pem("CERTIFICATE")),
            ("key".into(), pem("PRIVATE KEY")),
        ]);
        let s = submitted_files(files, None);
        assert_eq!(typed(&f, &s).unwrap().0.len(), 2);
        let s = submitted_files(
            BTreeMap::from([("cert".into(), vec![0x30, 0x82, 1, 2])]),
            Some("pw"),
        );
        assert!(typed(&f, &s).is_err());
        let s = submitted_files(
            BTreeMap::from([("cert".into(), vec![b'a'; FILE_MAX + 1])]),
            None,
        );
        assert!(typed(&f, &s).unwrap_err()[0].contains("too large"));
    }

    #[test]
    fn saml_login_page_must_be_https() {
        let mut p = prompt(1, 1, None, vec![field("cookie", true, true)]);
        p.kind = PromptKind::Saml;
        let f = fill(&p, MemStore::default());
        for (url, shown) in [
            ("https://idp.example/saml", true),
            ("http://idp.example/saml", false),
            ("javascript:alert(1)", false),
            ("https://idp.example/\u{202e}x", false),
        ] {
            p.login_url = Some(url.into());
            let v = view(&p, "corp", &f, true, 1, vec![]);
            assert_eq!(v.login_url.is_some(), shown, "{url}");
            assert_eq!(v.refused.is_some(), !shown, "{url}");
        }
    }

    #[test]
    fn title_is_profile_and_subtitle_names_the_ask() {
        let mut p = prompt(1, 1, None, vec![field("password", true, false)]);
        let f = fill(&p, MemStore::default());
        let v = view(&p, "Work VPN", &f, true, 1, vec![]);
        assert_eq!(
            (v.title.as_str(), v.subtitle.as_str()),
            ("Work VPN", "Password needed to connect")
        );
        p.kind = PromptKind::Otp;
        assert_eq!(
            view(&p, "w", &f, true, 1, vec![]).subtitle,
            "One-time code needed to connect"
        );
        p.kind = PromptKind::Xauth;
        assert_eq!(
            view(&p, "w", &f, true, 1, vec![]).subtitle,
            "XAuth needed to connect"
        );
        p.kind = PromptKind::Notice;
        assert_eq!(
            view(&p, "w", &f, true, 1, vec![]).subtitle,
            "Message from the Gateway"
        );
    }

    #[test]
    fn submitted_debug_hides_values() {
        let s = submitted(&[("password", "hunter2-secret")]);
        assert!(!format!("{s:?}").contains("hunter2-secret"));
    }
}
